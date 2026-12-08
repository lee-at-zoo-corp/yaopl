#include <errno.h>
#include <kernel.h>
#include <sifcmd.h>
#include <stdbool.h>
#include <string.h>
#include <timer.h>

#include "ee_tcp.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"

#define EE_TCP_STACK_BYTES (4u * 1024)
// Some games poll for disc I/O in a high-priority EE thread. The worker
// must run while that caller is ready, and sleeps between polls.
#define EE_TCP_WORKER_PRIORITY 1
// SetAlarm measures time in horizontal scanlines, approximately 64 us each.
#define EE_TCP_BUSY_LINES 4
#define EE_TCP_IDLE_LINES 16
#define EE_TCP_TIMEOUT_MS 8000u
#define EE_TCP_DMA_TIMEOUT_MS 64u
#define EE_TICKS_PER_MS (2u * kBUSCLK / 1000u)
extern void *_gp;

static uint8_t stack[EE_TCP_STACK_BYTES] __attribute__((aligned(64)));
#ifdef EE_SMB
void *const ee_tcp_stack_top = stack + sizeof(stack);
#endif
static EeTcpRxRing incoming;
static EeTcpPacket outgoing __attribute__((aligned(64)));
static EeTcpCredit receive_credit __attribute__((aligned(64)));
// Leave unread datagrams in the ring until the application has consumed
// the current TCP payload. The raw lwIP callback takes ownership of its pbuf.
static struct pbuf *stream_packet;
static unsigned int stream_offset;

static struct netif adapter;
static struct tcp_pcb *connection;
static EeTcpConfig config;
static uint32_t remote_ring;
static uint32_t received_packets, sent_packets;
static uint32_t timer_mark;
static bool established, closed;
static volatile bool running;
static int worker_id = -1;
static int vblank_handler = -1;
static bool initialize_stack;

bool EeTcpStartDmaToIop(void *source, uint32_t destination, unsigned int size, EeTcpDma *dma)
{
    SifWriteBackDCache(source, size);
    SifDmaTransfer_t transfer = {
        .src = source,
        .dest = (void *)(uintptr_t)destination,
        .size = size,
    };

    const uint32_t started = cpu_ticks();
    int id;
    do {
        int interrupts_enabled = DIntr();
        id = running ? isceSifSetDma(&transfer, 1) : 0;
        if (interrupts_enabled)
            EIntr();
        if (!running)
            return false;
        if (id == 0 && cpu_ticks() - started >= EE_TCP_DMA_TIMEOUT_MS * EE_TICKS_PER_MS)
            return false;
    } while (id == 0);

    *dma = (EeTcpDma){.id = id, .started = started};
    return true;
}

bool EeTcpWaitForDma(const EeTcpDma *dma)
{
    // The caller may modify its staging buffer as soon as this transfer ends.
    while (running && sceSifDmaStat(dma->id) >= 0) {
        if (cpu_ticks() - dma->started >= EE_TCP_DMA_TIMEOUT_MS * EE_TICKS_PER_MS) {
            running = false;
            return false;
        }
    }
    return running;
}

bool EeTcpDmaToIop(void *source, uint32_t destination, unsigned int size)
{
    EeTcpDma dma;
    return EeTcpStartDmaToIop(source, destination, size, &dma) && EeTcpWaitForDma(&dma);
}

static err_t sendIp(struct netif *interface, struct pbuf *packet, struct ip_addr *address)
{
    (void)interface;
    (void)address;
    const volatile EeTcpCredit *credit = UNCACHED_SEG(&incoming.credit);
    if (sent_packets - credit->sequence >= EE_TCP_TX_SLOTS ||
        packet->tot_len > sizeof(outgoing.data))
        return ERR_MEM;

    outgoing.length = packet->tot_len;
    outgoing.crypto_slot = 0;
    unsigned int offset = 0;
    for (const struct pbuf *part = packet; part != NULL; part = part->next) {
        memcpy(outgoing.data + offset, part->payload, part->len);
        offset += part->len;
    }
    outgoing.sequence = sent_packets + 1;
    uint32_t target = remote_ring + (sent_packets % EE_TCP_TX_SLOTS) * sizeof(outgoing);
    if (!EeTcpDmaToIop(&outgoing, target, sizeof(outgoing)))
        return ERR_MEM;
    sent_packets++;
    return ERR_OK;
}

static err_t initInterface(struct netif *interface)
{
    interface->output = sendIp;
    interface->mtu = EE_TCP_MTU;
    return ERR_OK;
}

static bool pollTcp(void)
{
    if (config.poll_link != NULL)
        config.poll_link(config.link_context);
    unsigned int count = 0;
    while (running && count < config.receive_slots && stream_packet == NULL) {
        EeTcpPacket *packet = &incoming.packets[received_packets % config.receive_slots];
        const volatile EeTcpPacket *published = UNCACHED_SEG(packet);
        if (published->sequence != received_packets + 1)
            break;

        unsigned int length = published->length;
        unsigned int slot = published->crypto_slot;
        const void *data = NULL;
        if (slot == 0) {
            InvalidDCache(packet, (uint8_t *)packet + sizeof(*packet));
            data = packet->data;
        } else if (config.receive_slot != NULL) {
            data = config.receive_slot(config.link_context, slot - 1);
        }
        if (data != NULL && length > 0 && length <= EE_TCP_MTU) {
            struct pbuf *payload = pbuf_alloc(PBUF_RAW, length, PBUF_POOL);
            if (payload == NULL)
                break;
            memcpy(payload->payload, data, length);
            ip_input(payload, &adapter);
        }
        received_packets++;
        count++;
    }

    if (count != 0) {
        receive_credit.sequence = received_packets;
        EeTcpDmaToIop(&receive_credit, remote_ring + offsetof(EeTcpTxRing, credit), sizeof(receive_credit));
    }
    const uint32_t now = cpu_ticks();
    if (now - timer_mark >= TCP_TMR_INTERVAL * EE_TICKS_PER_MS) {
        tcp_tmr();
        timer_mark = now;
    }
    return count != 0;
}

static void wakeWorker(s32 alarm, u16 lines, void *thread)
{
    (void)alarm;
    (void)lines;
    int id = (int)(intptr_t)thread;
    ee_thread_status_t status;
    if (iReferThreadStatus(id, &status) >= 0 && status.stack == stack)
        iWakeupThread(id);
    ExitHandler();
}

static int wakeOnVblank(int cause)
{
    (void)cause;
    if (running && config.pending != NULL && config.pending()) {
        ee_thread_status_t status;
        if (iReferThreadStatus(worker_id, &status) >= 0 && status.stack == stack &&
            status.status == THS_WAIT)
            iWakeupThread(worker_id);
    }
    ExitHandler();
    return 0;
}

static void pollAndSleep(unsigned int lines)
{
    if (!pollTcp() && running && !config.manual) {
        // Games can reset the alarm timer or temporarily use its slots.
        // The VBlank handler wakes a pending command in either case.
        SetAlarm(lines, wakeWorker, (void *)(intptr_t)GetThreadId());
        SleepThread();
    }
}

static err_t onReceive(void *argument, struct tcp_pcb *pcb, struct pbuf *packet, err_t error)
{
    (void)argument;
    (void)pcb;
    if (error != ERR_OK)
        return error;
    if (packet == NULL) {
        closed = true;
        return ERR_OK;
    }

    stream_packet = packet;
    stream_offset = 0;
    return ERR_OK;
}

static err_t onConnect(void *argument, struct tcp_pcb *pcb, err_t error)
{
    (void)argument;
    if (error == ERR_OK) {
        tcp_recv(pcb, onReceive);
        established = true;
    }
    return error;
}

static void onError(void *argument, err_t error)
{
    (void)argument;
    (void)error;
    connection = NULL;
}

static bool beforeTimeout(uint32_t started)
{
    return running && cpu_ticks() - started < EE_TCP_TIMEOUT_MS * EE_TICKS_PER_MS;
}

int EeTcpClose(void)
{
    if (connection != NULL) {
        tcp_abort(connection);
        connection = NULL;
    }
    established = false;
    closed = false;
    if (stream_packet != NULL) {
        pbuf_free(stream_packet);
        stream_packet = NULL;
    }
    return 0;
}

int EeTcpConnect(uint32_t address, uint16_t port)
{
    EeTcpClose();
    struct ip_addr remote = {.addr = address};
    connection = tcp_new();
    if (connection == NULL)
        return -ENOMEM;
    tcp_err(connection, onError);
    connection->flags |= TF_NODELAY;
    if (config.source_port != 0 && tcp_bind(connection, &adapter.ip_addr, config.source_port) != ERR_OK) {
        EeTcpClose();
        return -EIO;
    }
    if (tcp_connect(connection, &remote, port, onConnect) != ERR_OK)
        return -EIO;

    const uint32_t started = cpu_ticks();
    while (connection != NULL && !established && beforeTimeout(started))
        pollAndSleep(EE_TCP_BUSY_LINES);
    return connection != NULL && established ? 0 : -ETIMEDOUT;
}

int EeTcpSend(const void *data, unsigned int length)
{
    const uint32_t started = cpu_ticks();
    while (connection != NULL && beforeTimeout(started)) {
        if (tcp_sndbuf(connection) >= length && tcp_write(connection, data, length, 1) == ERR_OK) {
            tcp_output(connection);
            return length;
        }
        pollAndSleep(EE_TCP_BUSY_LINES);
    }
    return -EIO;
}

int EeTcpReceive(void *data, unsigned int length)
{
    const uint32_t started = cpu_ticks();
    while (stream_packet == NULL && connection != NULL && !closed && beforeTimeout(started))
        pollAndSleep(EE_TCP_BUSY_LINES);
    if (stream_packet == NULL)
        return -EIO;

    unsigned int pending = stream_packet->len - stream_offset;
    if (length > pending)
        length = pending;
    memcpy(data, (const uint8_t *)stream_packet->payload + stream_offset, length);
    stream_offset += length;
    if (length == pending) {
        pbuf_free(stream_packet);
        stream_packet = NULL;
    }

    if (connection != NULL) {
        tcp_recved(connection, length);
        // Send the final ACK before waiting for another burst.
        const volatile EeTcpPacket *next = UNCACHED_SEG(&incoming.packets[received_packets % config.receive_slots]);
        if (stream_packet == NULL && next->sequence != received_packets + 1 &&
            (connection->flags & TF_ACK_DELAY)) {
            connection->flags &= ~TF_ACK_DELAY;
            tcp_ack_now(connection);
        }
    }
    return length;
}

static void initializeTcp(void)
{
    if (!initialize_stack)
        return;
    mem_init();
    memp_init();
    pbuf_init();
    netif_init();
    tcp_init();
    struct ip_addr local = {.addr = config.local};
    struct ip_addr netmask = {.addr = config.netmask};
    struct ip_addr gateway = {.addr = config.gateway};
    netif_add(&adapter, &local, &netmask, &gateway, NULL, initInterface, ip_input);
    netif_set_default(&adapter);
    initialize_stack = false;
    timer_mark = cpu_ticks();
}

static void serviceRequest(void)
{
    if (config.service != NULL && config.pending())
        config.service();
}

#ifdef EE_SMB
bool EeTcpIsManual(void)
{
    return running && config.manual;
}

void EeTcpService(void)
{
    if (!running)
        return;
    initializeTcp();
    serviceRequest();
    pollTcp();
}
#endif

static void worker(void *unused)
{
    (void)unused;
    initializeTcp();
    while (running) {
        serviceRequest();
        pollAndSleep(EE_TCP_IDLE_LINES);
    }
    ExitThread();
}

uint32_t EeTcpReceiveRing(void)
{
    memset(&incoming, 0, sizeof(incoming));
    SifWriteBackDCache(&incoming, sizeof(incoming));
    return (uint32_t)(uintptr_t)&incoming;
}

static bool startWorker(void)
{
    ee_thread_t thread = {
        .func = worker,
        .stack = stack,
        .stack_size = sizeof(stack),
        .gp_reg = &_gp,
        .initial_priority = EE_TCP_WORKER_PRIORITY,
    };
    worker_id = CreateThread(&thread);
    if (worker_id < 0)
        return false;
    if (vblank_handler < 0) {
        vblank_handler = AddIntcHandler(INTC_VBLANK_S, wakeOnVblank, 0);
        if (vblank_handler < 0) {
            EeTcpPause();
            return false;
        }
    }
    EnableIntc(INTC_VBLANK_S);
    running = true;
    if (StartThread(worker_id, NULL) < 0) {
        EeTcpPause();
        return false;
    }
    return true;
}

bool EeTcpStart(uint32_t iop_ring, const EeTcpConfig *settings)
{
    if ((settings->receive_slots != EE_TCP_LAN_RX_SLOTS && settings->receive_slots != EE_TCP_TAILSCALE_RX_SLOTS) ||
        !EeTcpValidIopBuffer(iop_ring, sizeof(EeTcpTxRing)))
        return false;

    EeTcpPause();
    remote_ring = iop_ring;
    config = *settings;
    stream_packet = NULL;
    received_packets = sent_packets = 0;
    connection = NULL;
    established = closed = false;
    initialize_stack = true;
    if (config.claim_link != NULL && !config.claim_link(true))
        return false;
    if (config.manual) {
        running = true;
        return true;
    }
    return startWorker();
}

#ifdef EE_SMB
bool EeTcpStartWorker(void)
{
    if (!EeTcpIsManual())
        return false;
    config.manual = false;
    timer_mark = cpu_ticks();
    return startWorker();
}
#endif

void EeTcpPause(void)
{
    running = false;
    // A sleeping worker from the old session must not wake and service
    // the new session while the loader is polling it on the same stack.
    ee_thread_status_t status;
    if (worker_id >= 0 && ReferThreadStatus(worker_id, &status) >= 0 && status.stack == stack) {
        if (status.status != THS_DORMANT)
            TerminateThread(worker_id);
        DeleteThread(worker_id);
    }
    worker_id = -1;
    // IOP resets leave the EE interrupt table intact. Keep the VBlank
    // handler installed so a pending interrupt still has a handler.
    if (config.claim_link != NULL) {
        config.claim_link(false);
        config.claim_link = NULL;
    }
}
bool EeTcpValidIopBuffer(uint32_t address, unsigned int length)
{
    return address != 0 && address % SIF_DMA_ALIGNMENT == 0 &&
           length <= EE_TCP_IOP_RAM_BYTES && address <= EE_TCP_IOP_RAM_BYTES - length;
}

