#include <sifman.h>
#include <stdbool.h>
#include <sysclib.h>
#include <thbase.h>

#include "chacha20poly1305.h"
#include "ee_crypto_client.h"
#include "../../common/ee_tcp_bridge.h"
#include "../ee_crypto.h"

#define EE_CRYPTO_TIMEOUT_US 8000u
// The EE SMB worker may be completing a sector DMA before it polls crypto.
#define EE_CRYPTO_SMB_TIMEOUT_US 32000u
#define EE_CRYPTO_POLL_US    100u
#define EE_CRYPTO_DMA_RETRIES 8u

static TailscaleCryptoRequest requests[TAILSCALE_CRYPTO_SLOTS] __attribute__((aligned(SIF_DMA_ALIGNMENT)));
static TailscaleCryptoReply replies[TAILSCALE_CRYPTO_SLOTS] __attribute__((aligned(SIF_DMA_ALIGNMENT)));
static uint32_t submitted[TAILSCALE_CRYPTO_SLOTS];
static uint32_t ee_address, ee_generation, timeout_ticks, smb_timeout_ticks;
static unsigned int pending_slots;
static bool stalled, waiting_for_late_replies;

static bool completedSlot(unsigned int slot)
{
    const volatile TailscaleCryptoCompletion *completed = &replies[slot].completion;
    return completed->sequence == requests[slot].sequence && completed->generation == ee_generation;
}

bool tailscaleEeCryptoConfigure(uint32_t address, uint32_t generation)
{
    if (ee_address == address && ee_generation == generation)
        return false;

    iop_sys_clock_t timeout;
    USec2SysClock(EE_CRYPTO_TIMEOUT_US, &timeout);
    timeout_ticks = timeout.lo;
    USec2SysClock(EE_CRYPTO_SMB_TIMEOUT_US, &timeout);
    smb_timeout_ticks = timeout.lo;
    ee_address = address;
    ee_generation = generation;
    return true;
}

bool tailscaleEeCryptoAvailable(void)
{
    if (waiting_for_late_replies) {
        for (unsigned int slot = 0; slot < TAILSCALE_CRYPTO_SLOTS; ++slot) {
            if ((pending_slots & (1u << slot)) != 0) {
                if (!completedSlot(slot))
                    return false;
                memset(requests[slot].key, 0, sizeof(requests[slot].key));
                pending_slots &= ~(1u << slot);
            }
        }
        waiting_for_late_replies = false;
        stalled = false;
    }
    return ee_address != 0 && ee_generation != 0 && !stalled;
}

bool tailscaleEeCryptoStage(unsigned int slot, const uint8_t *input, size_t offset, size_t length,
                            uint64_t nonce, const uint8_t key[32], bool preview_only)
{
    TailscaleCryptoRequest *request = &requests[slot];
    // Small packets take less time to open locally than a trip through the mailbox.
    if (!tailscaleEeCryptoAvailable() || length < TAILSCALE_CRYPTO_MIN_LENGTH ||
        length > TAILSCALE_MTU + TAILSCALE_CRYPTO_TAG_SIZE || offset > sizeof(request->packet.input) - length)
        return false;

    memcpy(request->packet.input, input, offset + length);
    memcpy(request->key, key, sizeof(request->key));
    request->nonce = nonce;
    request->length = length;
    request->offset = offset;
    request->reply = (uint32_t)(uintptr_t)&replies[slot];
    request->preview_only = preview_only;
    request->generation = ee_generation;
    if (++request->sequence == 0)
        ++request->sequence;
    return true;
}

void tailscaleEeCryptoSubmit(unsigned int first, unsigned int count)
{
    if (!tailscaleEeCryptoAvailable())
        return;

    unsigned int contiguous = TAILSCALE_CRYPTO_SLOTS - first;
    if (contiguous > count)
        contiguous = count;
    // DMA the whole burst with a second descriptor only when the ring wraps.
    SifDmaTransfer_t transfers[] = {
        {.src = &requests[first], .dest = (void *)(uintptr_t)(ee_address + first * sizeof(requests[0])),
         .size = contiguous * sizeof(requests[0])},
        {.src = requests, .dest = (void *)(uintptr_t)ee_address,
         .size = (count - contiguous) * sizeof(requests[0])},
    };
    for (unsigned int tries = 0; !sceSifSetDma(transfers, contiguous == count ? 1 : 2); tries++) {
        if (tries == EE_CRYPTO_DMA_RETRIES) {
            stalled = true;
            return;
        }
        DelayThread(EE_CRYPTO_POLL_US);
    }

    iop_sys_clock_t now;
    GetSystemTime(&now);
    for (unsigned int i = 0; i < count; ++i) {
        unsigned int slot = (first + i) % TAILSCALE_CRYPTO_SLOTS;
        submitted[slot] = now.lo;
        pending_slots |= 1u << slot;
    }
}

const uint8_t *tailscaleEeCryptoCollect(unsigned int slot, uint8_t *local_plaintext)
{
    TailscaleCryptoRequest *request = &requests[slot];
    TailscaleCryptoReply *reply = &replies[slot];
    const volatile TailscaleCryptoCompletion *completed = &reply->completion;
    // Let EE TCP consume the packets already decrypted while we wait for this one.
    if (request->preview_only && !completedSlot(slot))
        eeTcpBridgeFlush();
    uint32_t timeout = request->preview_only ? smb_timeout_ticks : timeout_ticks;
    while (true) {
        if (completedSlot(slot)) {
            pending_slots &= ~(1u << slot);
            memset(request->key, 0, sizeof(request->key));
            return completed->authenticated ? reply->plaintext : NULL;
        }

        iop_sys_clock_t now;
        GetSystemTime(&now);
        if (stalled || (uint32_t)(now.lo - submitted[slot]) >= timeout)
            break;
        DelayThread(EE_CRYPTO_POLL_US);
    }

    // Either DMA may still be in flight. Only recycle the ring after all
    // outstanding replies have arrived.
    if (!stalled)
        waiting_for_late_replies = request->preview_only;
    stalled = true;
    return chacha20poly1305_decrypt(local_plaintext, request->packet.input + request->offset, request->length,
                                   NULL, 0, request->nonce, request->key) ? local_plaintext : NULL;
}
