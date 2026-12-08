#include <intrman.h>
#include <sifman.h>
#include <sysclib.h>
#include <thbase.h>

#include "ee_tcp_bridge.h"

#define EE_TCP_DMA_POLL_US 100u
#define EE_TCP_DMA_RETRY_LIMIT 4u
// Start delivering long bursts while the IOP is still collecting packets.
#define EE_TCP_FORWARD_BATCH_PACKETS 4u
#ifdef EE_TCP_LAN
#define EE_TCP_BRIDGE_RX_SLOTS EE_TCP_LAN_RX_SLOTS
#else
#define EE_TCP_BRIDGE_RX_SLOTS EE_TCP_TAILSCALE_RX_SLOTS
#endif

static EeTcpTxRing outgoing;
static EeTcpPacket forwarding[EE_TCP_BRIDGE_RX_SLOTS] __attribute__((aligned(64)));
static EeTcpCredit request_credit __attribute__((aligned(64)));
static uint32_t queued_packets, submitted_packets, received_packets;
static uint32_t slot_sequence[EE_TCP_TAILSCALE_RX_SLOTS];
static uint32_t ee_ring;
static int forwarding_dma, credit_dma;

int eeTcpBridgeSetRing(uint32_t address)
{
    if (address != 0 && (address < EE_TCP_SECTION_ADDRESS ||
                        address > EE_TCP_SECTION_END - sizeof(EeTcpRxRing) ||
                        address % SIF_DMA_ALIGNMENT != 0))
        return -1;
    // The last submitted DMA follows all earlier batches on the same channel.
    while (forwarding_dma != 0 && sceSifDmaStat(forwarding_dma) >= 0)
        ;
    forwarding_dma = 0;
    ee_ring = address;
    queued_packets = submitted_packets = received_packets = 0;
    while (credit_dma != 0 && sceSifDmaStat(credit_dma) >= 0)
        ;
    request_credit.sequence = 0;
    memset(slot_sequence, 0, sizeof(slot_sequence));
    memset(&outgoing, 0, sizeof(outgoing));
    return address == 0 ? 0 : (int)(uintptr_t)&outgoing;
}

bool eeTcpBridgeActive(void)
{
    return ee_ring != 0;
}

bool eeTcpBridgeSlotHeld(unsigned int slot)
{
    const volatile EeTcpCredit *credit = &outgoing.credit;
    uint32_t pending = slot_sequence[slot] - credit->sequence;
    return pending != 0 && pending <= EE_TCP_BRIDGE_RX_SLOTS;
}

void eeTcpBridgeFlush(void)
{
    unsigned int pending = queued_packets - submitted_packets;
    if (pending == 0)
        return;

    SifDmaTransfer_t transfers[EE_TCP_BRIDGE_RX_SLOTS];
    unsigned int count = 0;
    for (unsigned int done = 0; done < pending;) {
        unsigned int index = (submitted_packets + done) % EE_TCP_BRIDGE_RX_SLOTS;
        const bool inline_packet = forwarding[index].crypto_slot == 0;
        unsigned int run = 1;
        // Adjacent inline packets share a descriptor. Crypto slots only need metadata.
        while (inline_packet && done + run < pending && index + run < EE_TCP_BRIDGE_RX_SLOTS &&
               forwarding[index + run].crypto_slot == 0)
            run++;
        unsigned int offset = inline_packet ? 0 : offsetof(EeTcpPacket, length);
        transfers[count++] = (SifDmaTransfer_t){
            .src = (uint8_t *)&forwarding[index] + offset,
            .dest = (void *)(uintptr_t)(ee_ring + index * sizeof(EeTcpPacket) + offset),
            .size = run * sizeof(EeTcpPacket) - offset,
        };
        done += run;
    }

    int irq;
    CpuSuspendIntr(&irq);
    int dma = sceSifSetDma(transfers, count);
    CpuResumeIntr(irq);
    if (dma != 0) {
        forwarding_dma = dma;
        submitted_packets = queued_packets;
    }
}

static void queuePacket(const void *packet, size_t length, unsigned int crypto_slot)
{
    const volatile EeTcpCredit *credit = &outgoing.credit;
    // The EE returns credit after consuming a slot, so both sides can reuse it.
    for (unsigned int tries = 0; queued_packets - credit->sequence >= EE_TCP_BRIDGE_RX_SLOTS; tries++) {
        eeTcpBridgeFlush();
        if (tries == EE_TCP_DMA_RETRY_LIMIT)
            return;
        DelayThread(EE_TCP_DMA_POLL_US);
    }

    EeTcpPacket *entry = &forwarding[queued_packets % EE_TCP_BRIDGE_RX_SLOTS];
    if (crypto_slot == 0)
        memcpy(entry->data, packet, length);
    entry->length = length;
    entry->crypto_slot = crypto_slot;
    entry->sequence = ++queued_packets;
    if (crypto_slot != 0)
        slot_sequence[crypto_slot - 1] = queued_packets;
    if (queued_packets - submitted_packets >= EE_TCP_FORWARD_BATCH_PACKETS)
        eeTcpBridgeFlush();
}

bool eeTcpBridgeReceive(const void *packet, size_t length)
{
    if (ee_ring == 0)
        return false;
    if (length <= sizeof(forwarding[0].data))
        queuePacket(packet, length, 0);
    return true;
}

void eeTcpBridgeReceiveSlot(unsigned int slot, size_t length)
{
    if (ee_ring != 0)
        queuePacket(NULL, length, slot + 1);
}

void eeTcpBridgeDrain(bool (*send)(const void *packet, unsigned int length))
{
    if (ee_ring == 0)
        return;

    for (unsigned int sent = 0; sent < EE_TCP_TX_SLOTS; sent++) {
        const EeTcpPacket *packet = &outgoing.packets[received_packets % EE_TCP_TX_SLOTS];
        const volatile EeTcpPacket *published = packet;
        if (published->sequence != received_packets + 1)
            break;
        if (published->length <= sizeof(packet->data))
            send(packet->data, published->length);
        received_packets++;
    }

    if (request_credit.sequence == received_packets ||
        (credit_dma != 0 && sceSifDmaStat(credit_dma) >= 0))
        return;

    uint32_t previous = request_credit.sequence;
    request_credit.sequence = received_packets;
    SifDmaTransfer_t dma = {
        .src = &request_credit,
        .dest = (void *)(uintptr_t)(ee_ring + offsetof(EeTcpRxRing, credit)),
        .size = sizeof(request_credit),
    };
    credit_dma = sceSifSetDma(&dma, 1);
    if (credit_dma == 0)
        request_credit.sequence = previous;
}
