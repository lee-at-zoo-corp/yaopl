#ifndef OPL_EE_TCP_MAILBOX_H
#define OPL_EE_TCP_MAILBOX_H

#include <stdint.h>
#include "../../../include/sif_dma.h"

// All adapters carry IPv4 datagrams. Keep a common MTU for LAN and WireGuard.
#define EE_TCP_MTU 1280u
// The LAN adapter reserves a small range so a new session can pick a fresh port.
#define EE_TCP_LAN_FIRST_PORT 61440u
#define EE_TCP_LAN_PORT_COUNT 32u
#define EE_TCP_LAN_EXPORT 43
#define OPL_EE_LAN_PS2IP_VERSION 0x0104
#define EE_TCP_TX_SLOTS 8u
#define EE_TCP_LAN_RX_SLOTS 32u
#define EE_TCP_TAILSCALE_RX_SLOTS 8u
#define EE_TCP_IOP_RAM_BYTES (2u * 1024 * 1024)
#define EE_TCP_SECTION_ADDRESS 0x000C0000u
// End of the network stack plus the EE SMB disc DMA buffers in ee_core/linkfile.
#define EE_TCP_SECTION_END 0x000D9000u

typedef struct
{
    uint32_t sequence;
    uint32_t reserved[3];
} EeTcpCredit;

typedef struct
{
    uint8_t data[EE_TCP_MTU];
    uint32_t length;
    uint32_t crypto_slot; // Zero for an inline packet, otherwise the crypto slot plus one.
    uint32_t reserved;
    uint32_t sequence;
} EeTcpPacket;

typedef struct
{
    EeTcpPacket packets[EE_TCP_TX_SLOTS] __attribute__((aligned(64)));
    EeTcpCredit credit __attribute__((aligned(64)));
} EeTcpTxRing;

typedef struct
{
    EeTcpPacket packets[EE_TCP_LAN_RX_SLOTS] __attribute__((aligned(64)));
    // Both transports return transmit credits at this offset.
    EeTcpCredit credit __attribute__((aligned(64)));
} EeTcpRxRing;

typedef struct
{
    uint32_t ring;
} EeTcpTransportAddress;

_Static_assert(sizeof(EeTcpCredit) == SIF_DMA_ALIGNMENT, "Packet credits occupy a SIF quadword");
_Static_assert(sizeof(EeTcpPacket) % SIF_DMA_ALIGNMENT == 0, "Packets must end on a SIF boundary");

#endif
