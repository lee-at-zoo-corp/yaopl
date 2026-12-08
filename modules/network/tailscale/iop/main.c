#include "irx_imports.h"

#include "tunnel.h"
#ifdef TAILSCALE_LEGACY_IP
#include "../../common/ee_tcp.h"
#include "../../common/ee_tcp_bridge.h"
#endif
#include "derp.h"
#include "../../../../include/sif_dma.h"

IRX_ID("tailscale", 1, 0);

#define TUNNEL_IDLE_POLL_US 2000

#ifdef TAILSCALE_LEGACY_IP
// Yield to the network stack, then return quickly while data is arriving.
#define TUNNEL_BUSY_POLL_US 100
static struct pbuf *received_packets;
static struct pbuf **receive_tail = &received_packets;
#endif

static struct netif interface;
static bool interface_added;
static bool route_enabled;
static uint8_t outbound[TAILSCALE_MTU];
static TailscalePeer pending_peer;
#ifdef TAILSCALE_LEGACY_IP
static EeTcpTransportAddress pending_ring;
#endif
static volatile int pending;
static uint32_t result;
static TailscaleHandoff handoff;
static int done;
#ifndef TAILSCALE_LEGACY_IP
static int route_done;
#endif
static uint8_t rpc_data[SIF_DMA_ROUND_UP(sizeof(TailscalePeer))] __attribute__((aligned(64)));

static err_t route_output(struct netif *netif, struct pbuf *packet, TUNNEL_NETIF_DEST *destination)
{
    (void)netif;
    (void)destination;
    if (packet->tot_len > TAILSCALE_MTU)
        return ERR_RTE;

    unsigned int offset = 0;
    for (const struct pbuf *part = packet; part != NULL; part = part->next) {
        if (part->len > packet->tot_len - offset)
            return ERR_RTE;
        memcpy(outbound + offset, part->payload, part->len);
        offset += part->len;
        if (offset == packet->tot_len)
            break;
    }
    return offset == packet->tot_len && tunnel_enqueue(outbound, offset) ? ERR_OK : ERR_MEM;
}

static err_t init_route(struct netif *netif)
{
    netif->name[0] = 't';
    netif->name[1] = 's';
    netif->mtu = TAILSCALE_MTU;
    netif->output = route_output;
#ifdef TAILSCALE_LEGACY_IP
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP | NETIF_FLAG_POINTTOPOINT;
#endif
    return ERR_OK;
}

static void apply_route(void *unused)
{
    (void)unused;
    TunnelAddress address = {0};
    TunnelAddress mask = {.addr = 0xffffffffu};
    TunnelAddress gateway = {0};

    if (route_enabled) {
        memcpy(&address.addr, pending_peer.local, 4);
        // The SMB transport itself only admits the configured peer, not the entire address range.
        mask.addr = 0x0000c0ffu;
    }

    if (!interface_added && route_enabled)
        interface_added = netif_add(&interface, &address, &mask, &gateway, NULL, init_route, tcpip_input) != NULL;
    else if (interface_added) {
        netif_set_ipaddr(&interface, &address);
        netif_set_netmask(&interface, &mask);
    }
#ifndef TAILSCALE_LEGACY_IP
    if (interface_added) {
        if (route_enabled) {
            netif_set_link_up(&interface);
            netif_set_up(&interface);
        } else {
            netif_set_down(&interface);
        }
    }
    SignalSema(route_done);
#endif
}

static bool set_route(bool enabled)
{
    route_enabled = enabled;
#ifdef TAILSCALE_LEGACY_IP
    int irq;
    CpuSuspendIntr(&irq);
    apply_route(NULL);
    CpuResumeIntr(irq);
#else
    if (tcpip_callback(apply_route, NULL) != ERR_OK)
        return false;
    WaitSema(route_done);
#endif
    return !enabled || interface_added;
}

int tunnel_udp_open(void)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = __builtin_bswap16(TAILSCALE_UDP_PORT);

    int fd = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
        return -1;
    if (lwip_bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        lwip_close(fd);
        return -1;
    }
    return fd;
}

void tunnel_udp_close(int fd)
{
    lwip_close(fd);
}

int tunnel_udp_read(int fd, void *packet, size_t length, TailscaleEndpoint *source)
{
    struct sockaddr_in address;
    socklen_t size = sizeof(address);
#ifdef TAILSCALE_LEGACY_IP
    int count = lwip_recvfrom(fd, NULL, 0, packet, length, MSG_DONTWAIT, (struct sockaddr *)&address, &size);
#else
    int count = lwip_recvfrom(fd, packet, length, MSG_DONTWAIT, (struct sockaddr *)&address, &size);
#endif
    if (count > 0) {
        memcpy(source->address, &address.sin_addr.s_addr, sizeof(source->address));
        source->port = __builtin_bswap16(address.sin_port);
    }
    return count;
}

int tunnel_udp_write(int fd, const void *packet, size_t length, const TailscaleEndpoint *destination)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = __builtin_bswap16(destination->port);
    memcpy(&address.sin_addr.s_addr, destination->address, sizeof(destination->address));
    return lwip_sendto(fd, (void *)packet, length, 0, (struct sockaddr *)&address, sizeof(address));
}

void tunnel_receive_ip(const void *packet, size_t length)
{
    if (!interface_added)
        return;
#ifdef TAILSCALE_LEGACY_IP
    if (eeTcpBridgeReceive(packet, length))
        return;

    // Each tunnel packet fits in one pool buffer, so its next pointer can queue packets.
    struct pbuf *payload = pbuf_alloc(TUNNEL_PBUF_RAW, length, PBUF_POOL);
#else
    struct pbuf *payload = pbuf_alloc(TUNNEL_PBUF_RAW, length, TUNNEL_PBUF_RAM);
#endif
    if (payload == NULL)
        return;
    memcpy(payload->payload, packet, length);
#ifdef TAILSCALE_LEGACY_IP
    *receive_tail = payload;
    receive_tail = &payload->next;
#else
    if (tcpip_input(payload, &interface) != ERR_OK)
        pbuf_free(payload);
#endif
}

#ifdef TAILSCALE_LEGACY_IP
void tunnel_flush_ip(void)
{
    if (received_packets != NULL) {
        struct pbuf *packets = received_packets;
        received_packets = NULL;
        receive_tail = &received_packets;
        tcpip_input_batch(packets, &interface);
    }
}
#endif

static void worker(void *unused)
{
    (void)unused;
    for (;;) {
        if (pending != 0) {
            int command = pending;
            result = 0;
            if (command == TAILSCALE_RPC_START) {
                if (!set_route(false) || !tunnel_start(&pending_peer) || !set_route(true)) {
                    tunnel_stop();
                    set_route(false);
                    result = -1;
                }
            } else if (command == TAILSCALE_RPC_STOP) {
                tunnel_stop();
                if (!set_route(false))
                    result = -1;
            } else if (command == TAILSCALE_RPC_HANDOFF) {
                tunnel_handoff(&handoff);
#ifdef TAILSCALE_LEGACY_IP
            } else if (command == TAILSCALE_RPC_EE_TCP) {
                result = eeTcpBridgeSetRing(pending_ring.ring);
#endif
            } else if (command == TAILSCALE_RPC_USE_DERP && !tunnel_use_derp()) {
                result = -1;
            }
            pending = 0;
            memset(&pending_peer, 0, sizeof(pending_peer));
            SignalSema(done);
        }
#ifdef TAILSCALE_LEGACY_IP
        eeTcpBridgeDrain(tunnel_enqueue);
#endif
        tunnel_poll();
#ifdef TAILSCALE_LEGACY_IP
        eeTcpBridgeFlush();
        if (received_packets != NULL) {
            tunnel_flush_ip();
            DelayThread(TUNNEL_BUSY_POLL_US);
            continue;
        }
        if (eeTcpBridgeActive()) {
            DelayThread(TUNNEL_BUSY_POLL_US);
            continue;
        }
#endif
        DelayThread(TUNNEL_IDLE_POLL_US);
    }
}

static void *rpc_handler(int command, void *data, int size)
{
    uint32_t *reply = data;
    if (command == TAILSCALE_RPC_STATUS) {
        *reply = tunnel_status();
#ifdef TAILSCALE_LEGACY_IP
    } else if (command == TAILSCALE_RPC_EE_TCP && size == sizeof(pending_ring)) {
        memcpy(&pending_ring, data, size);
        pending = command;
        WaitSema(done);
        *reply = result;
#endif
    } else if ((command == TAILSCALE_RPC_START && size == sizeof(pending_peer)) ||
               ((command == TAILSCALE_RPC_STOP || command == TAILSCALE_RPC_USE_DERP ||
                 command == TAILSCALE_RPC_HANDOFF) && size == 0)) {
        if (command == TAILSCALE_RPC_START)
            memcpy(&pending_peer, data, sizeof(pending_peer));
        pending = command;
        WaitSema(done);
        if (command == TAILSCALE_RPC_HANDOFF)
            memcpy(data, &handoff, sizeof(handoff));
        else
            *reply = result;
    } else {
        *reply = -1;
    }
    return reply;
}

static void rpc_thread(void *unused)
{
    (void)unused;
    static SifRpcDataQueue_t queue;
    static SifRpcServerData_t server;
    sceSifInitRpc(0);
    sceSifSetRpcQueue(&queue, GetThreadId());
    sceSifRegisterRpc(&server, TAILSCALE_RPC_ID, rpc_handler, rpc_data, NULL, NULL, &queue);
    sceSifRpcLoop(&queue);
}

int _start(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    iop_sema_t semaphore = {.initial = 0, .max = 1};
    iop_thread_t thread = {.attr = TH_C, .thread = worker, .priority = 53, .stacksize = 0x1800};
    done = CreateSema(&semaphore);
    if (done < 0)
        return MODULE_NO_RESIDENT_END;
#ifndef TAILSCALE_LEGACY_IP
    route_done = CreateSema(&semaphore);
    if (route_done < 0) {
        DeleteSema(done);
        return MODULE_NO_RESIDENT_END;
    }
#endif
    int network_thread = CreateThread(&thread);
    int server_thread = -1;
    if (network_thread >= 0) {
        thread.thread = rpc_thread;
        server_thread = CreateThread(&thread);
        if (server_thread >= 0) {
            if (StartThread(network_thread, NULL) == 0 && StartThread(server_thread, NULL) == 0) {
                derp_tcp_init();
#ifdef TAILSCALE_LEGACY_IP
                ps2ip_set_receive_hook(tunnel_capture_frame);
#endif
                return MODULE_RESIDENT_END;
            }
            TerminateThread(network_thread);
            DeleteThread(server_thread);
        }
        DeleteThread(network_thread);
    }

#ifndef TAILSCALE_LEGACY_IP
    DeleteSema(route_done);
#endif
    DeleteSema(done);
    return MODULE_NO_RESIDENT_END;
}
