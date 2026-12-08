#include "include/tailscale.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gsKit.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <kernel.h>
#include <sifrpc.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <time.h>
#include <timer.h>
#include <unistd.h>

#include "include/config.h"
#include "include/ethsupport.h"
#include "include/extern_irx.h"
#include "include/ioman.h"
#include "include/opl.h"
#include "include/system.h"
#include "include/util.h"
#include "httpclient.h"
#include "modules/network/tailscale/control.h"

#include "blake2s.h"
#include "crypto.h"
#include "x25519.h"

// The TS2021 publicKey from https://controlplane.tailscale.com/key?v=131.
static const uint8_t coordination_public[TAILSCALE_NOISE_KEY_SIZE] = {
    0x7d, 0x27, 0x92, 0xf9, 0xc9, 0x8d, 0x75, 0x3d,
    0x20, 0x42, 0x47, 0x15, 0x36, 0x80, 0x19, 0x49,
    0x10, 0x4c, 0x24, 0x7f, 0x95, 0xea, 0xc7, 0x70,
    0xf8, 0xfb, 0x32, 0x15, 0x95, 0xe2, 0x17, 0x3b,
};

static TailscaleControl control;
static TailscalePeer selected_peer;
static char selected_hostname[HTTP_CLIENT_DNS_NAME_MAX];
static SifRpcClientData_t rpc __attribute__((aligned(64)));
static TailscalePeer rpc_peer __attribute__((aligned(64)));
static int rpc_result __attribute__((aligned(64)));
static uint8_t identity_seed[32];
static uint8_t session_seed[32];
static uint8_t node_public[32];
static uint8_t assigned_ip[4];
static uint16_t home_derp;
static unsigned int serial;
static int tcp = -1;
static int session_lock = -1;
static uint64_t io_deadline;
static volatile bool active;
static volatile bool disconnect_pending;
static bool peer_ready;

static const int login_wait_seconds = 5 * 60;
static const int login_poll_seconds = 15;
static const int login_probe_seconds = 8;
static const int address_wait_seconds = 20;
static const int direct_tunnel_wait_seconds = 6;
static const unsigned int tunnel_poll_us = 50 * 1000;
// Keep bulk reads below the PS2IP socket RPC's 1 KiB transfer limit.
static const size_t socket_io_chunk = 512;
static const unsigned int socket_poll_us = 50 * 1000;

typedef struct
{
    uint64_t generation;
    uint8_t seed[32];
    uint8_t checksum[32];
} TailscaleIdentityRecord;

enum {
    IDENTITY_PATH_SIZE = 256,
    // The BDM FatFs driver returns FRESULT values directly for failed opens.
    FATFS_NO_FILE = 4,
    FATFS_NO_PATH = 5,
    // Socket option levels are forwarded as-is to the IOP's lwIP stack.
    PS2IP_SOL_SOCKET = 0x0fff,
    PS2IP_MSG_DONTWAIT = 0x08,
};

static void identity_checksum(const TailscaleIdentityRecord *record, uint8_t checksum[32])
{
    blake2s(checksum, 32, NULL, 0, record, offsetof(TailscaleIdentityRecord, checksum));
}

static TailscaleIdentityStatus read_identity_record(char *path, TailscaleIdentityRecord *record)
{
    errno = 0;
    int fd = openFile(path, O_RDONLY);
    if (fd < 0) {
        bool fatfs_missing = strncmp(path, "mass", 4) == 0 && (errno == FATFS_NO_FILE || errno == FATFS_NO_PATH);
        return errno == ENOENT || fatfs_missing ? TAILSCALE_IDENTITY_MISSING : TAILSCALE_IDENTITY_UNREADABLE;
    }

    uint8_t extra;
    bool complete = read(fd, record, sizeof(*record)) == sizeof(*record) && read(fd, &extra, 1) == 0;
    if (close(fd) < 0 || !complete || record->generation == 0)
        return TAILSCALE_IDENTITY_UNREADABLE;

    uint8_t checksum[32];
    identity_checksum(record, checksum);
    bool valid = crypto_equal(record->checksum, checksum, sizeof(checksum));
    crypto_zero(checksum, sizeof(checksum));
    return valid ? TAILSCALE_IDENTITY_READY : TAILSCALE_IDENTITY_UNREADABLE;
}

static TailscaleIdentityStatus load_identity(TailscaleIdentityRecord *record, char paths[2][IDENTITY_PATH_SIZE], int *slot)
{
    const config_set_t *settings = configGetByType(CONFIG_OPL);
    const char *filename = settings ? settings->filename : NULL;
    const char *slash = filename ? strrchr(filename, '/') : NULL;
    if (!slash)
        return TAILSCALE_IDENTITY_UNREADABLE;

    for (int i = 0; i < 2; i++) {
        int length = snprintf(paths[i], IDENTITY_PATH_SIZE, "%.*s/tsid%d.dat", (int)(slash - filename), filename, i);
        if (length < 0 || length >= IDENTITY_PATH_SIZE)
            return TAILSCALE_IDENTITY_UNREADABLE;
    }

    TailscaleIdentityRecord slots[2];
    TailscaleIdentityStatus status[2];
    for (int i = 0; i < 2; i++)
        status[i] = read_identity_record(paths[i], &slots[i]);

    TailscaleIdentityStatus result = TAILSCALE_IDENTITY_UNREADABLE;
    bool first = status[0] == TAILSCALE_IDENTITY_READY;
    bool second = status[1] == TAILSCALE_IDENTITY_READY;
    if ((first || second) && (!first || !second || crypto_equal(slots[0].seed, slots[1].seed, sizeof(record->seed)))) {
        *slot = second && (!first || slots[1].generation > slots[0].generation);
        *record = slots[*slot];
        result = TAILSCALE_IDENTITY_READY;
    } else if (status[0] == TAILSCALE_IDENTITY_MISSING && status[1] == TAILSCALE_IDENTITY_MISSING) {
        *slot = 1;
        result = TAILSCALE_IDENTITY_MISSING;
    }
    crypto_zero(slots, sizeof(slots));
    return result;
}

TailscaleIdentityStatus tailscaleIdentityStatus(void)
{
    TailscaleIdentityRecord record;
    char paths[2][IDENTITY_PATH_SIZE];
    int slot;
    TailscaleIdentityStatus status = load_identity(&record, paths, &slot);
    crypto_zero(&record, sizeof(record));
    return status;
}

static bool write_identity_record(char *path, TailscaleIdentityRecord *record)
{
    identity_checksum(record, record->checksum);
    int fd = openFile(path, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0)
        return false;
    bool written = write(fd, record, sizeof(*record)) == sizeof(*record);
    if (close(fd) < 0 || !written)
        return false;

    TailscaleIdentityRecord saved;
    bool verified = read_identity_record(path, &saved) == TAILSCALE_IDENTITY_READY &&
                    crypto_equal(record, &saved, sizeof(saved));
    crypto_zero(&saved, sizeof(saved));
    return verified;
}

static bool prepare_identity(const uint8_t *seed)
{
    TailscaleIdentityRecord record = {0};
    char paths[2][IDENTITY_PATH_SIZE];
    int slot;
    TailscaleIdentityStatus status = load_identity(&record, paths, &slot);
    if (status == TAILSCALE_IDENTITY_MISSING && seed)
        memcpy(record.seed, seed, sizeof(record.seed));
    else if (status != TAILSCALE_IDENTITY_READY)
        return false;

    // Reserve the next generation on the older slot before deriving any session keys.
    bool saved = false;
    if (record.generation < UINT64_MAX) {
        record.generation++;
        saved = write_identity_record(paths[1 - slot], &record);
    }
    if (saved) {
        static const char purpose[] = "YAOPL session v1";
        uint64_t now = GetTimerSystemTime();
        blake2s_ctx ctx;
        blake2s_init(&ctx, sizeof(session_seed), record.seed, sizeof(record.seed));
        blake2s_update(&ctx, purpose, sizeof(purpose) - 1);
        blake2s_update(&ctx, &record.generation, sizeof(record.generation));
        blake2s_update(&ctx, &now, sizeof(now));
        blake2s_final(&ctx, session_seed);
        crypto_zero(&ctx, sizeof(ctx));
        memcpy(identity_seed, record.seed, sizeof(identity_seed));
        serial = 0;
    }
    crypto_zero(&record, sizeof(record));
    return saved;
}

static bool lock_session(void)
{
    if (session_lock < 0) {
        ee_sema_t semaphore = {.init_count = 1, .max_count = 1};
        session_lock = CreateSema(&semaphore);
    }
    return session_lock >= 0 && WaitSema(session_lock) >= 0;
}

static void unlock_session(void)
{
    SignalSema(session_lock);
}

static uint64_t socket_deadline(void)
{
    uint64_t limit = GetTimerSystemTime() + Sec2TimerBusClock(login_poll_seconds);
    return io_deadline != 0 && io_deadline < limit ? io_deadline : limit;
}

static bool socket_has_error(int fd)
{
    int error;
    socklen_t length = sizeof(error);
    return getsockopt(fd, PS2IP_SOL_SOCKET, SO_ERROR, &error, &length) != 0 ||
           length != sizeof(error) || error != 0;
}

static bool socket_wait_connected(int fd)
{
    if (fd < 0 || fd >= FD_SETSIZE)
        return false;

    uint64_t deadline = socket_deadline();
    while (!disconnect_pending && GetTimerSystemTime() < deadline) {
        struct timeval timeout = {0};
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(fd, &ready);
        int result = select(fd + 1, NULL, &ready, NULL, &timeout);
        if (result < 0)
            return false;
        if (result > 0 && FD_ISSET(fd, &ready))
            return !socket_has_error(fd);
        usleep(socket_poll_us);
    }
    return false;
}

static int socket_transfer(int fd, void *buffer, size_t length, bool writing)
{
    if (length > socket_io_chunk)
        length = socket_io_chunk;

    uint64_t deadline = socket_deadline();
    while (!disconnect_pending && GetTimerSystemTime() < deadline) {
        // The EE wrappers pass flags to lwIP and lose its distinction between
        // EWOULDBLOCK and other negative results. Check SO_ERROR before retrying.
        int result = writing ? send(fd, buffer, length, PS2IP_MSG_DONTWAIT) :
                               recv(fd, buffer, length, PS2IP_MSG_DONTWAIT);
        if (result >= 0)
            return result;
        if (socket_has_error(fd))
            return -1;
        usleep(socket_poll_us);
    }
    return -1;
}

static int socket_read(void *context, void *buffer, size_t length)
{
    return socket_transfer(*(int *)context, buffer, length, false);
}

static int socket_write(void *context, const void *buffer, size_t length)
{
    return socket_transfer(*(int *)context, (void *)buffer, length, true);
}

static int connect_tcp(struct in_addr ip)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(80), .sin_addr = ip};
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0)
        return -1;

    if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0) {
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0)
            return fd;

        // The PS2SDK connect wrapper maps every negative lwIP result to ENFILE.
        // After readiness, read the actual connection result from the IOP socket.
        if (socket_wait_connected(fd))
            return fd;
    }
    close(fd);
    return -1;
}

static void derive(uint8_t key[32], const uint8_t seed[32], const char *label, unsigned int counter)
{
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32, seed, 32);
    blake2s_update(&ctx, label, strlen(label));
    blake2s_update(&ctx, &counter, sizeof(counter));
    blake2s_final(&ctx, key);
    crypto_zero(&ctx, sizeof(ctx));
}

static void close_control(void)
{
    tailscale_control_close(&control);
    if (tcp >= 0) {
        close(tcp);
        tcp = -1;
    }
}

static const char *open_control(struct in_addr *cached_ip)
{
    struct in_addr ip = {0};
    if (cached_ip == NULL)
        cached_ip = &ip;
    close_control();
    // Resolve on the IOP so the DNS reply contains IPv4 bytes across SIF.
    if (cached_ip->s_addr == 0) {
        int result = HttpResolveIPv4(TAILSCALE_CONTROL_HOST, (u8 *)&cached_ip->s_addr);
        if (result == -ENXIO)
            return "Could not resolve the Tailscale server. Check DNS.";
        if (result != 0)
            return "The PS2 DNS resolver did not respond correctly.";
    }
    if (disconnect_pending)
        return "Tailscale is disconnecting.";
    tcp = connect_tcp(*cached_ip);
    if (tcp < 0)
        return "Could not reach the Tailscale server.";

    uint8_t machine[32], ephemeral[32];
    derive(machine, identity_seed, "YAOPL machine v1", 0);
    derive(ephemeral, session_seed, "YAOPL control ephemeral v1", ++serial);
    TailscaleStream stream = {.read = socket_read, .write = socket_write, .context = &tcp};
    bool connected = tailscale_control_start(&control, stream, machine, ephemeral, coordination_public);
    if (connected) {
        uint8_t private_key[32], public_key[32];
        uint8_t address[4] = {0}, mask[4], gateway[4];
        ethGetNetConfig(address, mask, gateway);
        derive(private_key, identity_seed, "YAOPL discovery v1", 0);
        x25519_base(public_key, private_key, 1);
        tailscale_control_set_discovery(&control, public_key, address, mask);
        tailscale_control_set_home_derp(&control, home_derp);
        crypto_zero(private_key, sizeof(private_key));
    }
    crypto_zero(machine, sizeof(machine));
    crypto_zero(ephemeral, sizeof(ephemeral));
    if (!connected)
        close_control();
    return connected ? NULL : "Could not complete the Tailscale handshake.";
}

static int call_iop(int command, const TailscalePeer *peer)
{
    if (rpc.server == NULL)
        return -1;
    if (peer != NULL)
        memcpy(&rpc_peer, peer, sizeof(rpc_peer));
    int result = SifCallRpc(&rpc, command, 0, peer != NULL ? &rpc_peer : NULL,
                            peer != NULL ? sizeof(rpc_peer) : 0,
                            &rpc_result, sizeof(rpc_result), NULL, NULL);
    crypto_zero(&rpc_peer, sizeof(rpc_peer));
    return result < 0 ? result : rpc_result;
}

static bool bind_iop(void)
{
    if (rpc.server != NULL)
        return true;
    if (sysLoadModuleBuffer(&tailscale_menu_irx, size_tailscale_menu_irx, 0, NULL) < 0)
        return false;
    return sysBindRpc(&rpc, TAILSCALE_RPC_ID) == 0;
}

bool tailscaleActive(void)
{
    return active && !disconnect_pending;
}

bool tailscaleAddress(uint8_t address[4])
{
    if (!tailscaleActive())
        return false;
    memcpy(address, assigned_ip, 4);
    return true;
}

static const char *register_node(struct in_addr *control_ip,
                                 bool (*show_login)(const char *url, unsigned int checks, const char *status))
{
    char url[TAILSCALE_LOGIN_URL_SIZE] = {0};
    char reply[TAILSCALE_LOGIN_URL_SIZE];
    uint64_t login_deadline = 0;
    uint64_t next_probe = 0;
    unsigned int checks = 0;
    const char *qr_error = "Could not display the Tailscale sign-in QR code.";
    const char *error = "Timed out waiting for Tailscale sign-in.";

    while (login_deadline == 0 || GetTimerSystemTime() < login_deadline) {
        const char *followup = url[0] != '\0' ? url : NULL;
        io_deadline = login_deadline;
        if (tcp < 0) {
            if (followup && !show_login(url, checks, "Reconnecting to Tailscale")) {
                error = qr_error;
                break;
            }
            if (open_control(control_ip) != NULL) {
                // Resolve again on the next attempt if the cached endpoint stopped working.
                control_ip->s_addr = 0;
                sleep(1);
                continue;
            }
        }

        if (followup && GetTimerSystemTime() >= next_probe) {
            // A completed browser login may be reflected in the map before a long poll returns.
            if (!show_login(url, ++checks, "Checking assigned address")) {
                error = qr_error;
                break;
            }
            uint64_t probe_deadline = GetTimerSystemTime() + Sec2TimerBusClock(login_probe_seconds);
            io_deadline = probe_deadline < login_deadline ? probe_deadline : login_deadline;
            active = tailscale_control_probe_ipv4(&control, node_public, assigned_ip);
            next_probe = GetTimerSystemTime() + Sec2TimerBusClock(login_poll_seconds);
            if (active) {
                error = NULL;
                break;
            }
            if (!tailscale_noise_ready(&control.noise)) {
                close_control();
                continue;
            }
        }

        if (followup) {
            if (!show_login(url, ++checks, "Waiting for registration reply")) {
                error = qr_error;
                break;
            }
            io_deadline = next_probe < login_deadline ? next_probe : login_deadline;
        }
        TailscaleRegistration status = tailscale_control_register(&control, node_public, followup, reply);
        if (status == TAILSCALE_REGISTRATION_AUTHORIZED) {
            error = NULL;
            break;
        }
        if (status == TAILSCALE_REGISTRATION_LOGIN) {
            if (strcmp(url, reply) != 0 && !show_login(reply, checks, "Waiting for confirmation")) {
                error = qr_error;
                break;
            }
            memcpy(url, reply, strlen(reply) + 1);
            if (login_deadline == 0) {
                uint64_t now = GetTimerSystemTime();
                login_deadline = now + Sec2TimerBusClock(login_wait_seconds);
                next_probe = now + Sec2TimerBusClock(login_poll_seconds);
                continue;
            }
        } else if (status == TAILSCALE_REGISTRATION_RETRY && followup) {
            // Reconnect with the same machine and node keys, then poll the same URL.
            show_login(url, checks, "Closing the previous connection");
            close_control();
        } else if (status != TAILSCALE_REGISTRATION_PENDING) {
            if (status == TAILSCALE_REGISTRATION_DENIED)
                error = "The Tailscale server rejected the sign-in.";
            else if (status == TAILSCALE_REGISTRATION_EXPIRED)
                error = "The Tailscale server says the device key expired.";
            else
                error = "Could not read a Tailscale registration response.";
            break;
        }
        sleep(1);
    }

    io_deadline = 0;
    crypto_zero(url, sizeof(url));
    crypto_zero(reply, sizeof(reply));
    return error;
}

const char *tailscaleConnect(const uint8_t seed[32], bool (*show_login)(const char *url, unsigned int checks, const char *status),
                            void (*show_address_pending)(void))
{
    if (disconnect_pending)
        return "Tailscale is disconnecting.";
    if (!lock_session())
        return "Could not start the Tailscale session.";

    struct in_addr control_ip = {0};
    const char *error;
    if (!prepare_identity(seed)) {
        error = "Could not save the Tailscale identity on the OPL settings device.";
    } else if (ethLoadInitModules() != 0) {
        error = "Could not start Ethernet for Tailscale. Check the link and IP settings.";
    } else {
        uint8_t node_private[32];
        derive(node_private, identity_seed, "YAOPL node v1", 0);
        x25519_base(node_public, node_private, 1);
        crypto_zero(node_private, sizeof(node_private));
        error = open_control(&control_ip);
    }
    if (!error)
        error = register_node(&control_ip, show_login);
    if (!error && !active) {
        show_address_pending();
        io_deadline = GetTimerSystemTime() + Sec2TimerBusClock(address_wait_seconds);
        active = tailscale_control_ipv4(&control, node_public, assigned_ip);
        io_deadline = 0;
        if (!active)
            error = "Signed in to Tailscale, but could not retrieve its IPv4 address.";
    }

    if (!active) {
        close_control();
        crypto_zero(identity_seed, sizeof(identity_seed));
        crypto_zero(session_seed, sizeof(session_seed));
    }
    unlock_session();
    return error;
}

static void finish_disconnect(void)
{
    // This runs after the SMB request. Keep the route up until SMB has closed its socket.
    ethCloseSMB();
    if (lock_session()) {
        if (rpc.server != NULL)
            call_iop(TAILSCALE_RPC_STOP, NULL);
        active = peer_ready = false;
        home_derp = 0;
        close_control();
        crypto_zero(assigned_ip, sizeof(assigned_ip));
        crypto_zero(identity_seed, sizeof(identity_seed));
        crypto_zero(session_seed, sizeof(session_seed));
        crypto_zero(&selected_peer, sizeof(selected_peer));
        selected_hostname[0] = '\0';
        unlock_session();
    }
    ethInvalidateSMB();
    disconnect_pending = false;
}

bool tailscaleDisconnect(void)
{
    if (disconnect_pending)
        return true;
    if (!active)
        return false;

    // The menu must not wait on the session lock held by the SMB worker.
    disconnect_pending = true;
    if (ioPutRequest(IO_CUSTOM_SIMPLEACTION, &finish_disconnect) == IO_OK)
        return true;

    disconnect_pending = false;
    return false;
}

bool tailscaleDisconnecting(void)
{
    return disconnect_pending;
}

static void resolve_relays(TailscalePeer *peer)
{
    for (unsigned int i = 0; i < TAILSCALE_RELAY_COUNT && !disconnect_pending; i++) {
        TailscaleRelay *relay = &peer->relays[i];
        if (relay->port == 0 || relay->ipv4[0] != 0)
            continue;
        if (HttpResolveIPv4(relay->host, relay->ipv4) != 0)
            relay->port = 0;
    }
}

static TailscaleRouteStatus lookup_smb_route(const uint8_t remote[4], const char *hostname,
                                             uint16_t preferred_derp, TailscalePeer *peer)
{
    if (disconnect_pending)
        return TAILSCALE_ROUTE_UNAVAILABLE;
    tailscale_control_set_home_derp(&control, preferred_derp);
    TailscaleRouteStatus result = tailscale_control_route(&control, node_public, remote, hostname, peer);
    if (result != TAILSCALE_ROUTE_UNAVAILABLE || disconnect_pending || control.authorized || open_control(NULL) != NULL)
        return result;

    char url[TAILSCALE_LOGIN_URL_SIZE];
    TailscaleRegistration registration = tailscale_control_register(&control, node_public, NULL, url);
    crypto_zero(url, sizeof(url));
    switch (registration) {
        case TAILSCALE_REGISTRATION_AUTHORIZED:
            tailscale_control_set_home_derp(&control, preferred_derp);
            return tailscale_control_route(&control, node_public, remote, hostname, peer);
        case TAILSCALE_REGISTRATION_DENIED:
        case TAILSCALE_REGISTRATION_EXPIRED:
        case TAILSCALE_REGISTRATION_LOGIN:
            return TAILSCALE_ROUTE_REJECTED;
        default:
            return TAILSCALE_ROUTE_UNAVAILABLE;
    }
}

static TailscaleRouteStatus publish_home_derp(const TailscalePeer *peer)
{
    if (peer->derp_region == 0 || peer->derp_region == home_derp)
        return TAILSCALE_ROUTE_FOUND;

    // Announce the region when DERP authenticates so the SMB peer has a
    // return route for WireGuard handshakes as well as game traffic.
    TailscalePeer current = {.smb_port = peer->smb_port};
    TailscaleRouteStatus result = lookup_smb_route(peer->remote, NULL, peer->derp_region, &current);
    if (result == TAILSCALE_ROUTE_FOUND) {
        if (memcmp(peer->peer_public, current.peer_public, sizeof(peer->peer_public)) == 0 &&
            memcmp(peer->peer_disco, current.peer_disco, sizeof(peer->peer_disco)) == 0)
            home_derp = peer->derp_region;
        else
            result = TAILSCALE_ROUTE_REJECTED;
    }
    crypto_zero(&current, sizeof(current));
    return result;
}

static bool selected_smb_address_matches(const uint8_t remote[4], uint16_t port)
{
    return peer_ready && port == selected_peer.smb_port &&
           memcmp(selected_peer.remote, remote, sizeof(selected_peer.remote)) == 0;
}

static bool selected_smb_request_matches(const uint8_t remote[4], const char *hostname, uint16_t port)
{
    if (!hostname)
        return selected_smb_address_matches(remote, port);
    return peer_ready && port == selected_peer.smb_port && selected_hostname[0] != '\0' &&
           strcasecmp(hostname, selected_hostname) == 0;
}

static int wait_for_tunnel(const TailscalePeer *peer, int seconds, TailscaleRouteStatus *route)
{
    uint64_t deadline = GetTimerSystemTime() + Sec2TimerBusClock(seconds);
    bool relay_connected = false;
    while (!disconnect_pending && GetTimerSystemTime() < deadline) {
        int status = call_iop(TAILSCALE_RPC_STATUS, NULL);
        if (disconnect_pending)
            return 0;
        if (!relay_connected && (status == TAILSCALE_STATUS_DERP_CONNECTED || status == TAILSCALE_STATUS_DERP)) {
            relay_connected = true;
            *route = publish_home_derp(peer);
            if (*route == TAILSCALE_ROUTE_REJECTED)
                return 0;
        }
        if (status > 0)
            return status;
        usleep(tunnel_poll_us);
    }
    return !disconnect_pending && relay_connected ? TAILSCALE_STATUS_DERP_CONNECTED : 0;
}

static TailscaleSmbStatus select_smb(const uint8_t remote[4], const char *hostname, uint16_t port, uint8_t resolved[4])
{
    if (hostname && (hostname[0] == '\0' || strlen(hostname) >= sizeof(selected_hostname)))
        return TAILSCALE_SMB_PEER;
    if (!lock_session())
        return TAILSCALE_SMB_CONTROL;
    if (!tailscaleActive()) {
        unlock_session();
        return TAILSCALE_SMB_CONTROL;
    }

    TailscalePeer peer = {.smb_port = port};
    TailscaleSmbStatus result = TAILSCALE_SMB_CONTROL;
    TailscaleRouteStatus route = lookup_smb_route(remote, hostname, home_derp, &peer);
    if (disconnect_pending)
        goto done;
    if (route == TAILSCALE_ROUTE_UNAVAILABLE) {
        // An unreachable control plane says nothing about the existing data path.
        bool cached_ready = selected_smb_request_matches(remote, hostname, port) &&
                            call_iop(TAILSCALE_RPC_STATUS, NULL) > 0;
        result = cached_ready ? TAILSCALE_SMB_READY : TAILSCALE_SMB_CONTROL;
        goto done;
    }

    if (route == TAILSCALE_ROUTE_FOUND && selected_smb_address_matches(peer.remote, port) &&
        memcmp(peer.peer_public, selected_peer.peer_public, sizeof(peer.peer_public)) == 0 &&
        memcmp(peer.peer_disco, selected_peer.peer_disco, sizeof(peer.peer_disco)) == 0) {
        int status = call_iop(TAILSCALE_RPC_STATUS, NULL);
        if (status > 0) {
            if (status == TAILSCALE_STATUS_DERP)
                route = publish_home_derp(&peer);
            if (route != TAILSCALE_ROUTE_REJECTED) {
                result = TAILSCALE_SMB_READY;
                goto remember_target;
            }
        }
    }

    peer_ready = false;
    selected_hostname[0] = '\0';
    int status = 0;
    if (route == TAILSCALE_ROUTE_FOUND && bind_iop()) {
        resolve_relays(&peer);
        if (disconnect_pending)
            goto done;
        derive(peer.node_private, identity_seed, "YAOPL node v1", 0);
        derive(peer.disco_private, identity_seed, "YAOPL discovery v1", 0);
        memcpy(peer.underlay, control.underlay, sizeof(peer.underlay));
        derive(peer.random_seed, session_seed, "YAOPL menu WireGuard v1", ++serial);
        peer.unix_time = time(NULL);
        if (call_iop(TAILSCALE_RPC_START, &peer) == 0) {
            bool has_relay = peer.relays[0].port != 0 || peer.relays[1].port != 0;
            int wait_seconds = has_relay ? TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS : direct_tunnel_wait_seconds;
            status = wait_for_tunnel(&peer, wait_seconds, &route);
            if (disconnect_pending)
                goto done;
            if (status > 0) {
                peer.prefer_derp = status == TAILSCALE_STATUS_DERP;
                selected_peer = peer;
                peer_ready = true;
            }
        }
    }
    if (!peer_ready && rpc.server != NULL)
        call_iop(TAILSCALE_RPC_STOP, NULL);
    if (peer_ready)
        result = TAILSCALE_SMB_READY;
    else if (route == TAILSCALE_ROUTE_REJECTED)
        result = TAILSCALE_SMB_PEER;
    else if (status == TAILSCALE_STATUS_DERP_CONNECTED)
        result = TAILSCALE_SMB_WIREGUARD;
    else if (route == TAILSCALE_ROUTE_UNAVAILABLE)
        result = TAILSCALE_SMB_CONTROL;
    else
        result = TAILSCALE_SMB_TUNNEL;

remember_target:
    if (!disconnect_pending && result == TAILSCALE_SMB_READY)
        strcpy(selected_hostname, hostname ? hostname : "");

done:
    if (disconnect_pending)
        result = TAILSCALE_SMB_CONTROL;
    if (result == TAILSCALE_SMB_READY && resolved != NULL)
        memcpy(resolved, selected_peer.remote, sizeof(selected_peer.remote));
    crypto_zero(&peer, sizeof(peer));
    unlock_session();
    return result;
}

TailscaleSmbStatus tailscaleSelectSmb(const uint8_t remote[4], uint16_t port)
{
    return select_smb(remote, NULL, port, NULL);
}

TailscaleSmbStatus tailscaleSelectSmbHostname(const char *hostname, uint16_t port, uint8_t remote[4])
{
    return select_smb(NULL, hostname, port, remote);
}

bool tailscaleRetrySmbOverDerp(const uint8_t remote[4], uint16_t port)
{
    if (!lock_session())
        return false;

    bool ready = false;
    if (tailscaleActive() && selected_smb_address_matches(remote, port) &&
        call_iop(TAILSCALE_RPC_USE_DERP, NULL) == 0) {
        // A temporary map outage can leave an already authenticated peer usable.
        TailscaleRouteStatus route = TAILSCALE_ROUTE_FOUND;
        ready = wait_for_tunnel(&selected_peer, TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS, &route) == TAILSCALE_STATUS_DERP;
        if (ready) {
            selected_peer.force_derp = true;
            selected_peer.prefer_derp = true;
        } else if (!disconnect_pending) {
            call_iop(TAILSCALE_RPC_STOP, NULL);
            peer_ready = false;
        }
    }
    unlock_session();
    return ready;
}

bool tailscaleSmbReady(const uint8_t remote[4], uint16_t port)
{
    if (!lock_session())
        return false;
    bool ready = tailscaleActive() && selected_smb_address_matches(remote, port) &&
                 call_iop(TAILSCALE_RPC_STATUS, NULL) > 0;
    unlock_session();
    return ready;
}

bool tailscalePrepareGamePeer(const uint8_t remote[4], uint16_t port, TailscalePeer *peer)
{
    if (!lock_session())
        return false;

    bool ready = false;
    if (!tailscaleActive() || !selected_smb_address_matches(remote, port) || rpc.server == NULL)
        goto done;

    if (selected_peer.relays[0].port != 0 || selected_peer.relays[1].port != 0) {
        // The in-game driver cannot update the control plane if it needs DERP.
        uint64_t previous_deadline = io_deadline;
        io_deadline = GetTimerSystemTime() + Sec2TimerBusClock(login_probe_seconds);
        TailscaleRouteStatus route = publish_home_derp(&selected_peer);
        io_deadline = previous_deadline;
        if (route == TAILSCALE_ROUTE_REJECTED)
            goto done;
    }

    static TailscaleHandoff handoff __attribute__((aligned(64)));
    if (SifCallRpc(&rpc, TAILSCALE_RPC_HANDOFF, 0, NULL, 0, &handoff, sizeof(handoff), NULL, NULL) >= 0 &&
        handoff.status > 0 && handoff.unix_time != 0) {
        *peer = selected_peer;
        tailscaleApplyHandoff(peer, &handoff);
        derive(peer->random_seed, session_seed, "YAOPL game WireGuard v1", ++serial);
        ready = true;
    }

done:
    unlock_session();
    return ready;
}
