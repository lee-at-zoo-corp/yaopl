#ifndef OPL_TAILSCALE_EE_CRYPTO_H
#define OPL_TAILSCALE_EE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "../../../include/sif_dma.h"
#include "peer.h"

#define TAILSCALE_CRYPTO_TAG_SIZE 16u // Poly1305 authentication tag
#define TAILSCALE_CRYPTO_EE_STACK (4u * 1024)
#define TAILSCALE_EE_CACHE_LINE   64u
#define TAILSCALE_CRYPTO_BATCH    4u
// Leave room to submit a batch while the EE is processing the previous batch.
#define TAILSCALE_CRYPTO_SLOTS    (2u * TAILSCALE_CRYPTO_BATCH)
#define TAILSCALE_ETHERNET_HEADER 14u
#define TAILSCALE_IPV4_HEADER     20u
#define TAILSCALE_UDP_HEADER      8u
#define TAILSCALE_UDP_OFFSET      (TAILSCALE_ETHERNET_HEADER + TAILSCALE_IPV4_HEADER)
#define TAILSCALE_FRAME_HEADER    (TAILSCALE_UDP_OFFSET + TAILSCALE_UDP_HEADER)
#define TAILSCALE_TRANSPORT_HEADER 16u
#define TAILSCALE_CRYPTO_MIN_LENGTH 256u
// The IOP needs only the IP header and TCP ports, data offset and flags to
// validate the flow. Reserve the maximum IPv4 header plus a DMA quadword.
#define TAILSCALE_CRYPTO_IP_PREVIEW SIF_DMA_ROUND_UP(60u + 16u)
#define TAILSCALE_CRYPTO_FRAME_SIZE (TAILSCALE_FRAME_HEADER + TAILSCALE_TRANSPORT_HEADER + TAILSCALE_MTU + TAILSCALE_CRYPTO_TAG_SIZE)
#define TAILSCALE_CRYPTO_INPUT_SIZE (((TAILSCALE_CRYPTO_FRAME_SIZE + TAILSCALE_EE_CACHE_LINE - 1u) / TAILSCALE_EE_CACHE_LINE) * TAILSCALE_EE_CACHE_LINE)

typedef struct
{
    uint32_t generation;
    uint32_t authenticated;
    uint32_t reserved;
    uint32_t sequence;
} TailscaleCryptoCompletion;

typedef struct
{
    uint8_t plaintext[TAILSCALE_MTU];
    TailscaleCryptoCompletion completion;
} TailscaleCryptoReply;

typedef struct
{
    union
    {
        uint8_t input[TAILSCALE_CRYPTO_INPUT_SIZE];
        TailscaleCryptoReply output;
    } packet;
    uint8_t key[32];
    uint64_t nonce;
    uint32_t length;
    uint32_t offset;
    uint32_t reply;
    uint32_t preview_only;
    uint32_t generation;
    uint32_t sequence;
} TailscaleCryptoRequest;

typedef struct
{
    TailscaleCryptoRequest requests[TAILSCALE_CRYPTO_SLOTS] __attribute__((aligned(TAILSCALE_EE_CACHE_LINE)));
    uint8_t stack[TAILSCALE_CRYPTO_EE_STACK] __attribute__((aligned(TAILSCALE_EE_CACHE_LINE)));
} TailscaleCryptoWorkspace;

_Static_assert(sizeof(TailscaleCryptoReply) <= TAILSCALE_CRYPTO_INPUT_SIZE, "The DMA reply must fit in the request's packet buffer");
_Static_assert(sizeof(TailscaleCryptoRequest) % TAILSCALE_EE_CACHE_LINE == 0, "Keep each DMA request on separate cache lines");
_Static_assert(offsetof(TailscaleCryptoRequest, sequence) + sizeof(uint32_t) == sizeof(TailscaleCryptoRequest), "Sequence ends the DMA request");
_Static_assert(sizeof(TailscaleCryptoCompletion) == SIF_DMA_ALIGNMENT, "SIF DMA completion size");
_Static_assert(offsetof(TailscaleCryptoReply, completion) == sizeof(TailscaleCryptoReply) - sizeof(TailscaleCryptoCompletion), "Completion ends the DMA reply");
_Static_assert(sizeof(TailscaleCryptoReply) % SIF_DMA_ALIGNMENT == 0, "SIF DMA reply size");

#endif
