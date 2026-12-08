// IPv4 SMB tunnel around the MicroLink WireGuard handshake engine.
#include "tunnel.h"
#include "derp.h"
#include "disco.h"

#include <intrman.h>
#include <string.h>
#include <thbase.h>

#include "blake2s.h"
#include "chacha20poly1305.h"
#include "crypto.h"
#include "wireguard.h"

#define QUEUE_SIZE            5
#define TRANSPORT_HEADER_SIZE 16
#define POLL_BURST            8
#define DIRECT_TIMEOUT_MS    6000
#define RELAY_RETRY_MS        2000
#define DISCO_PROBE_MS        1000
#define SMB_FLOW_COUNT        8

static TailscalePeer connection;
static struct wireguard_device device;
static struct wireguard_peer *peer;
static unsigned int tx_read, tx_write;
static int socket_id = -1;
static uint32_t last_handshake;
static uint32_t last_send;
static uint64_t random_counter;
static uint64_t last_timestamp;
static uint64_t origin_usec;
static volatile int status;
static bool relaying;
static bool relay_open;
static bool relay_available;
static bool direct_timed_out;
static uint32_t path_started;
static TailscaleEndpoint direct;
static TailscaleEndpoint reflexive;
static bool use_discovery;
static bool direct_verified;
static bool advertised;
static bool probe_pending;
static uint8_t probe_txid[DISCO_TXID_SIZE];
static uint32_t last_probe;
static uint16_t smb_flows[SMB_FLOW_COUNT];
static unsigned int next_smb_flow;
static uint8_t datagram[TAILSCALE_MTU + TRANSPORT_HEADER_SIZE + WIREGUARD_AUTHTAG_LEN] __attribute__((aligned(4)));
static uint8_t cleartext[TAILSCALE_MTU] __attribute__((aligned(4)));
static struct
{
    unsigned int length;
    uint8_t data[TAILSCALE_MTU];
} queue[QUEUE_SIZE];

uint32_t wireguard_sys_now(void)
{
    iop_sys_clock_t clock;
    u32 seconds, usec;
    GetSystemTime(&clock);
    SysClock2USec(&clock, &seconds, &usec);
    return seconds * 1000u + usec / 1000u;
}

void wireguard_random_bytes(void *bytes, size_t length)
{
    uint8_t *output = bytes;
    uint8_t block[32];
    while (length > 0) {
        size_t count = length < sizeof(block) ? length : sizeof(block);
        random_counter++;
        blake2s(block, sizeof(block), connection.random_seed, sizeof(connection.random_seed),
                &random_counter, sizeof(random_counter));
        memcpy(output, block, count);
        output += count;
        length -= count;
    }
    crypto_zero(block, sizeof(block));
}

void wireguard_tai64n_now(uint8_t *output)
{
    iop_sys_clock_t clock;
    u32 seconds, usec;
    GetSystemTime(&clock);
    SysClock2USec(&clock, &seconds, &usec);
    uint64_t elapsed_usec = (uint64_t)seconds * 1000000u + usec - origin_usec;
    uint64_t nanos = (uint64_t)connection.unix_time * 1000000000ull + elapsed_usec * 1000u;
    if (nanos <= last_timestamp)
        nanos = last_timestamp + 1;
    last_timestamp = nanos;

    uint64_t tai = __builtin_bswap64(0x400000000000000aull + nanos / 1000000000ull);
    uint32_t part = __builtin_bswap32(nanos % 1000000000ull);
    memcpy(output, &tai, sizeof(tai));
    memcpy(output + sizeof(tai), &part, sizeof(part));
}

bool wireguard_is_under_load(void)
{
    return false;
}

static bool is_tailnet_ip(const uint8_t address[4])
{
    return address[0] == 100 && (address[1] & 0xc0) == 64;
}

static bool matches_smb(const uint8_t *packet, size_t length, bool incoming)
{
    if (length < 40 || (packet[0] >> 4) != 4 ||
        packet[9] != 6 || ((packet[6] & 0x3f) | packet[7]) != 0)
        return false;

    unsigned int offset = (packet[0] & 15) * 4u;
    if (offset < 20 || offset + 20u > length)
        return false;
    unsigned int tcp_header = (packet[offset + 12] >> 4) * 4u;
    if (tcp_header < 20 || offset + tcp_header > length)
        return false;

    const uint8_t *source = incoming ? connection.remote : connection.local;
    const uint8_t *destination = incoming ? connection.local : connection.remote;
    unsigned int port_offset = offset + (incoming ? 0 : 2);
    unsigned int port = (packet[port_offset] << 8) | packet[port_offset + 1];
    if (port != connection.smb_port || memcmp(packet + 12, source, 4) != 0 ||
        memcmp(packet + 16, destination, 4) != 0)
        return false;

    // This device offers no inbound services. Only accept replies to SMB
    // flows initiated here, even when the tailnet ACL allows incoming SYNs.
    unsigned int local_offset = offset + (incoming ? 2 : 0);
    uint16_t local_port = (packet[local_offset] << 8) | packet[local_offset + 1];
    if (local_port == 0)
        return false;
    bool opening = (packet[offset + 13] & 0x12) == 0x02;
    if (incoming && opening)
        return false;
    for (unsigned int i = 0; i < SMB_FLOW_COUNT; i++) {
        if (smb_flows[i] == local_port)
            return true;
    }
    if (incoming || !opening)
        return false;
    smb_flows[next_smb_flow] = local_port;
    next_smb_flow = (next_smb_flow + 1) % SMB_FLOW_COUNT;
    return true;
}

static void start_relay(void)
{
    advertised = false;
    relaying = true;
    status = 0;
    path_started = wireguard_sys_now();
    if (!relay_open)
        relay_open = derp_start(&connection, device.public_key);
}

static int transport_write(const void *packet, size_t length)
{
    if (relaying)
        return derp_write(packet, length);
    return socket_id >= 0 && direct_verified ? tunnel_udp_write(socket_id, packet, length, &direct) : -1;
}

static void set_ready(void)
{
    status = relaying ? TAILSCALE_STATUS_DERP : TAILSCALE_STATUS_DIRECT;
}

bool tunnel_start(const TailscalePeer *config)
{
    tunnel_stop();
    if (!is_tailnet_ip(config->local) || !is_tailnet_ip(config->remote) ||
        config->smb_port == 0 || config->unix_time == 0)
        return false;

    connection = *config;
    iop_sys_clock_t clock;
    u32 seconds, usec;
    GetSystemTime(&clock);
    SysClock2USec(&clock, &seconds, &usec);
    origin_usec = (uint64_t)seconds * 1000000u + usec;
    last_timestamp = 0;
    wireguard_init();
    if (!wireguard_device_init(&device, connection.node_private)) {
        tunnel_stop();
        return false;
    }
    peer = &device.peers[0];
    if (!wireguard_peer_init(&device, peer, connection.peer_public, NULL)) {
        tunnel_stop();
        return false;
    }

    for (unsigned int i = 0; i < TAILSCALE_RELAY_COUNT; i++) {
        if (config->relays[i].port != 0 && config->relays[i].ipv4[0] != 0)
            relay_available = true;
    }
    use_discovery = disco_start(config);
    direct.port = config->endpoint_port;
    memcpy(direct.address, config->endpoint, sizeof(direct.address));
    if (direct.address[0] == 0 || is_tailnet_ip(direct.address))
        direct.port = 0;
    if (!config->force_derp && (direct.port != 0 || use_discovery))
        socket_id = tunnel_udp_open();
    if ((socket_id < 0 || direct.port == 0) && !relay_available) {
        tunnel_stop();
        return false;
    }

    direct_verified = !use_discovery;
    if (socket_id < 0 || direct.port == 0 || (config->prefer_derp && relay_available))
        start_relay();
    last_send = path_started = wireguard_sys_now();
    last_handshake = last_send - REKEY_TIMEOUT * 1000u;
    last_probe = last_send - DISCO_PROBE_MS;
    return true;
}

bool tunnel_use_derp(void)
{
    if (peer == NULL || relaying || !relay_available)
        return false;

    // A direct WireGuard handshake worked but SMB could not open a TCP
    // connection. Close the UDP socket so discovery cannot switch back.
    if (socket_id >= 0)
        tunnel_udp_close(socket_id);
    socket_id = -1;
    start_relay();
    last_handshake = path_started - REKEY_TIMEOUT * 1000u;
    return true;
}

void tunnel_stop(void)
{
    int irq;
    CpuSuspendIntr(&irq);
    status = 0;
    tx_read = tx_write = 0;
    memset(smb_flows, 0, sizeof(smb_flows));
    next_smb_flow = 0;
    CpuResumeIntr(irq);
    if (socket_id >= 0)
        tunnel_udp_close(socket_id);
    socket_id = -1;
    derp_stop();
    disco_stop();
    direct = reflexive = (TailscaleEndpoint){0};
    use_discovery = direct_verified = advertised = probe_pending = false;
    relaying = relay_open = relay_available = false;
    direct_timed_out = false;
    peer = NULL;
    crypto_zero(&connection, sizeof(connection));
    crypto_zero(&device, sizeof(device));
}

bool tunnel_ready(void)
{
    return status != 0;
}

int tunnel_status(void)
{
    int ready = status;
    if (ready == 0 && relaying && derp_ready())
        return TAILSCALE_STATUS_DERP_CONNECTED;
    return ready;
}

bool tunnel_enqueue(const void *packet, unsigned int length)
{
    if (length > TAILSCALE_MTU)
        return false;

    int irq;
    CpuSuspendIntr(&irq);
    unsigned int next = (tx_write + 1) % QUEUE_SIZE;
    bool queued = tunnel_ready() && tx_read != next && matches_smb(packet, length, false);
    if (queued) {
        memcpy(queue[tx_write].data, packet, length);
        queue[tx_write].length = length;
        tx_write = next;
    }
    CpuResumeIntr(irq);
    return queued;
}

static void receive_data(size_t size)
{
    struct message_transport_data *message = (void *)datagram;
    struct wireguard_keypair *keypair = get_peer_keypair_for_idx(peer, message->receiver);
    if (keypair == NULL || !keypair->receiving_valid ||
        wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME))
        return;

    uint64_t nonce;
    memcpy(&nonce, message->counter, sizeof(nonce));
    if (nonce >= REJECT_AFTER_MESSAGES ||
        !wireguard_decrypt_packet(cleartext, message->enc_packet, size - TRANSPORT_HEADER_SIZE, nonce, keypair) ||
        !wireguard_check_replay(keypair, nonce))
        return;

    keypair->last_rx = wireguard_sys_now();
    keypair_update(peer, keypair);
    set_ready();

    size_t plaintext_size = size - TRANSPORT_HEADER_SIZE - WIREGUARD_AUTHTAG_LEN;
    if (plaintext_size < 20)
        return;
    size_t ip_size = (cleartext[2] << 8) | cleartext[3];
    if (ip_size <= plaintext_size && matches_smb(cleartext, ip_size, true))
        tunnel_receive_ip(cleartext, ip_size);
}

static bool send_data(const uint8_t *data, size_t length)
{
    struct wireguard_keypair *key = &peer->curr_keypair;
    if ((relaying && !derp_can_write()) || !key->valid || !key->sending_valid || key->sending_counter >= REJECT_AFTER_MESSAGES ||
        wireguard_expired(key->keypair_millis, REJECT_AFTER_TIME))
        return false;

    size_t padded = (length + 15u) & ~15u;
    struct message_transport_data *message = (void *)datagram;
    memset(message, 0, TRANSPORT_HEADER_SIZE + padded);
    message->type = MESSAGE_TRANSPORT_DATA;
    message->receiver = key->remote_index;
    uint64_t nonce = key->sending_counter++;
    memcpy(message->counter, &nonce, sizeof(nonce));
    if (length != 0)
        memcpy(message->enc_packet, data, length);
    chacha20poly1305_encrypt(message->enc_packet, message->enc_packet, padded, NULL, 0, nonce, key->sending_key);
    if (transport_write(datagram, TRANSPORT_HEADER_SIZE + padded + WIREGUARD_AUTHTAG_LEN) < 0)
        return false;
    last_send = wireguard_sys_now();
    return true;
}

static void receive_datagram(size_t size)
{
    switch (wireguard_get_message_type(datagram, size)) {
        case MESSAGE_HANDSHAKE_INITIATION: {
            struct message_handshake_initiation *message = (void *)datagram;
            if (wireguard_check_mac1(&device, datagram, offsetof(struct message_handshake_initiation, mac1), message->mac1) &&
                wireguard_process_initiation_message(&device, message) == peer) {
                struct message_handshake_response response;
                if (wireguard_create_handshake_response(&device, peer, &response)) {
                    wireguard_start_session(peer, false);
                    transport_write(&response, sizeof(response));
                }
            }
            break;
        }
        case MESSAGE_HANDSHAKE_RESPONSE: {
            struct message_handshake_response *message = (void *)datagram;
            if (wireguard_check_mac1(&device, datagram, offsetof(struct message_handshake_response, mac1), message->mac1) &&
                wireguard_process_handshake_response(&device, peer, message)) {
                wireguard_start_session(peer, true);
                send_data(NULL, 0);
                set_ready();
            }
            break;
        }
        case MESSAGE_COOKIE_REPLY:
            wireguard_process_cookie_message(&device, peer, (void *)datagram);
            break;
        case MESSAGE_TRANSPORT_DATA:
            receive_data(size);
            break;
    }
}

static bool same_endpoint(const TailscaleEndpoint *first, const TailscaleEndpoint *second)
{
    return first->port == second->port && memcmp(first->address, second->address, sizeof(first->address)) == 0;
}

static bool send_discovery(uint8_t type, const uint8_t *body, size_t length, const TailscaleEndpoint *destination)
{
    uint8_t packet[DISCO_MAX_OUTPUT];
    size_t size = disco_seal(packet, type, body, length);
    if (size == 0)
        return false;
    if (destination == NULL)
        return derp_write(packet, size) == (int)size;
    return tunnel_udp_write(socket_id, packet, size, destination) == (int)size;
}

static void probe_direct(void)
{
    if (!use_discovery || socket_id < 0 || direct.port == 0)
        return;

    uint32_t now = wireguard_sys_now();
    unsigned int interval = direct_verified && !relaying ? 15000 : DISCO_PROBE_MS;
    if (now - last_probe < interval)
        return;
    last_probe = now;

    uint8_t ping[DISCO_TXID_SIZE + 32];
    wireguard_random_bytes(probe_txid, sizeof(probe_txid));
    memcpy(ping, probe_txid, sizeof(probe_txid));
    memcpy(ping + sizeof(probe_txid), device.public_key, 32);
    probe_pending = send_discovery(DISCO_PING, ping, sizeof(ping), &direct);
    const TailscaleEndpoint *alternate = &connection.alternate_endpoint;
    if (!direct_verified && alternate->port != 0 && !same_endpoint(&direct, alternate))
        probe_pending |= send_discovery(DISCO_PING, ping, sizeof(ping), alternate);
}

static void advertise_endpoint(void)
{
    if (advertised || !use_discovery || !relaying || !derp_can_write() || socket_id < 0)
        return;

    uint8_t addresses[2 * DISCO_ADDRESS_SIZE];
    size_t size = 0;
    TailscaleEndpoint local = {.port = TAILSCALE_UDP_PORT};
    memcpy(local.address, connection.underlay, sizeof(local.address));
    if (local.address[0] != 0) {
        disco_encode_endpoint(addresses, &local);
        size += DISCO_ADDRESS_SIZE;
    }
    if (reflexive.port != 0 && !same_endpoint(&reflexive, &local)) {
        disco_encode_endpoint(addresses + size, &reflexive);
        size += DISCO_ADDRESS_SIZE;
    }
    if (size > 0)
        advertised = send_discovery(DISCO_CALL_ME, addresses, size, NULL);
}

static bool receive_discovery(size_t length, const TailscaleEndpoint *source)
{
    const uint8_t *message = disco_open(datagram, &length);
    if (message == NULL)
        return false;

    const uint8_t *body = message + DISCO_HEADER_SIZE;
    size_t body_length = length - DISCO_HEADER_SIZE;
    if (message[0] == DISCO_PING && body_length >= DISCO_TXID_SIZE) {
        static const TailscaleEndpoint unknown;
        uint8_t pong[DISCO_TXID_SIZE + DISCO_ADDRESS_SIZE];
        memcpy(pong, body, DISCO_TXID_SIZE);
        disco_encode_endpoint(pong + DISCO_TXID_SIZE, source == NULL ? &unknown : source);
        send_discovery(DISCO_PONG, pong, sizeof(pong), source);
        if (source != NULL && !direct_verified && !same_endpoint(source, &direct)) {
            direct = *source;
            last_probe = wireguard_sys_now() - DISCO_PROBE_MS;
        }
    } else if (message[0] == DISCO_PONG && source != NULL && probe_pending &&
               body_length >= DISCO_TXID_SIZE + DISCO_ADDRESS_SIZE &&
               memcmp(probe_txid, body, DISCO_TXID_SIZE) == 0) {
        probe_pending = false;
        direct = *source;
        direct_verified = true;
        disco_decode_endpoint(body + DISCO_TXID_SIZE, &reflexive);
        // A discovery pong only proves UDP reachability. When direct WireGuard
        // failed, give the relay time to complete its handshake before upgrading.
        if (relaying && (!direct_timed_out || tunnel_ready())) {
            relaying = false;
            direct_timed_out = false;
            path_started = wireguard_sys_now();
            if (tunnel_ready())
                set_ready();
            else
                last_handshake = path_started - REKEY_TIMEOUT * 1000u;
        }
    } else if (message[0] == DISCO_CALL_ME && message[1] == 0 && source == NULL &&
               !direct_verified && body_length % DISCO_ADDRESS_SIZE == 0) {
        for (size_t i = 0; i < body_length; i += DISCO_ADDRESS_SIZE) {
            TailscaleEndpoint candidate;
            if (disco_decode_endpoint(body + i, &candidate) && !is_tailnet_ip(candidate.address)) {
                direct = candidate;
                last_probe = wireguard_sys_now() - DISCO_PROBE_MS;
                break;
            }
        }
    }
    return true;
}

void tunnel_poll(void)
{
    if (peer == NULL)
        return;

    if (!relaying && relay_available && !tunnel_ready() &&
        wireguard_sys_now() - path_started >= DIRECT_TIMEOUT_MS) {
        direct_timed_out = true;
        direct_verified = !use_discovery;
        start_relay();
    }

    if (socket_id >= 0) {
        for (unsigned int i = 0; i < POLL_BURST; i++) {
            TailscaleEndpoint source;
            int size = tunnel_udp_read(socket_id, datagram, sizeof(datagram), &source);
            if (size <= 0)
                break;
            if (!receive_discovery(size, &source) && !relaying && direct_verified && same_endpoint(&source, &direct))
                receive_datagram(size);
        }
        probe_direct();
    }

    if (relaying && !relay_open && wireguard_sys_now() - path_started >= RELAY_RETRY_MS)
        start_relay();
    if (relay_open && !derp_poll()) {
        relay_open = false;
        if (relaying)
            path_started = wireguard_sys_now();
    }
    if (relaying && !derp_ready()) {
        status = 0;
        last_handshake = wireguard_sys_now() - REKEY_TIMEOUT * 1000u;
        return;
    }
    if (relay_open && derp_ready()) {
        for (unsigned int i = 0; i < POLL_BURST; i++) {
            int size = derp_read(datagram, sizeof(datagram));
            if (size <= 0)
                break;
            if (!receive_discovery(size, NULL))
                receive_datagram(size);
        }
    }

    if (peer->curr_keypair.valid && wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME))
        status = 0;
    bool can_send = relaying ? derp_can_write() : direct_verified;
    if (can_send && (!tunnel_ready() || wireguard_expired(peer->curr_keypair.keypair_millis, REKEY_AFTER_TIME)) &&
        wireguard_expired(last_handshake, REKEY_TIMEOUT)) {
        struct message_handshake_initiation initiation;
        last_handshake = wireguard_sys_now();
        if (wireguard_create_handshake_initiation(&device, peer, &initiation))
            transport_write(&initiation, sizeof(initiation));
    }

    for (unsigned int i = 0; i < POLL_BURST; i++) {
        int irq;
        CpuSuspendIntr(&irq);
        bool available = tunnel_ready() && tx_read != tx_write;
        CpuResumeIntr(irq);
        if (!available || !send_data(queue[tx_read].data, queue[tx_read].length))
            break;
        CpuSuspendIntr(&irq);
        tx_read = (tx_read + 1) % QUEUE_SIZE;
        CpuResumeIntr(irq);
    }
    if (tunnel_ready() && wireguard_expired(last_send, KEEPALIVE_TIMEOUT))
        send_data(NULL, 0);
    advertise_endpoint();
}
