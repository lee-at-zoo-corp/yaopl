#include <kernel.h>
#include <sifcmd.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "chacha20poly1305.h"
#include "crypto.h"
#include "tailscale_crypto.h"
#include "../../include/sif_dma.h"

// SetAlarm counts horizontal scan lines, about 64 microseconds each.
#define MAILBOX_ACTIVE_LINES 8
#define MAILBOX_IDLE_LINES   32
// Keep polling at the active interval for roughly 2 ms after receiving a packet.
#define MAILBOX_LINGER_POLLS 4
#define MAILBOX_PRIORITY    32
#define IOP_MEMORY_BYTES    (2u * 1024 * 1024)
#define MAILBOX_DMA_RETRIES 8u

extern void *_gp;

static int worker_thread = -1;
static void *worker_stack;
static volatile uint32_t active_generation;
static volatile bool waiting_for_session;
static volatile bool request_in_progress;
static volatile bool tcp_owns_polling;
static uint32_t last_generation, last_sequence[TAILSCALE_CRYPTO_SLOTS];
static unsigned int next_slot;

static void wakeCryptoWorker(s32 alarm, u16 lines, void *thread)
{
    (void)alarm;
    (void)lines;
    int thread_id = (int)(intptr_t)thread;
    ee_thread_status_t status;
    // ExecPS2 can recycle a thread ID. Only wake the thread using our reserved stack.
    if (iReferThreadStatus(thread_id, &status) >= 0 && status.stack == worker_stack)
        iWakeupThread(thread_id);
    ExitHandler();
}

static void completeCryptoRequest(TailscaleCryptoWorkspace *workspace, unsigned int slot,
                                  uint32_t generation, uint32_t sequence)
{
    TailscaleCryptoRequest *request = &workspace->requests[slot];
    // Each request publishes its header in its last DMA quadword.
    InvalidDCache(request, (uint8_t *)request + sizeof(*request));
    uint32_t length = request->length;
    uint32_t offset = request->offset;
    uint32_t iop_reply = request->reply;
    bool preview_only = request->preview_only;
    if (request->generation != generation || request->sequence != sequence ||
        length < TAILSCALE_CRYPTO_TAG_SIZE || length > TAILSCALE_MTU + TAILSCALE_CRYPTO_TAG_SIZE ||
        offset > sizeof(request->packet.input) - length ||
        iop_reply == 0 || (iop_reply & (SIF_DMA_ALIGNMENT - 1)) != 0 ||
        iop_reply > IOP_MEMORY_BYTES - sizeof(TailscaleCryptoReply))
        return;

    // The ciphertext can start at an unaligned offset inside the raw frame.
    // Move it to the start of the slot so SIF can DMA the decrypted reply.
    uint8_t *packet = request->packet.input;
    if (offset != 0) {
        for (unsigned int i = 0; i < length; i++)
            packet[i] = packet[i + offset];
    }
    bool authenticated = chacha20poly1305_decrypt(packet, packet, length, NULL, 0,
                                                request->nonce, request->key);
    TailscaleCryptoReply *reply = &request->packet.output;
    if (authenticated) {
        size_t plaintext_length = length - TAILSCALE_CRYPTO_TAG_SIZE;
        memset(reply->plaintext + plaintext_length, 0, sizeof(reply->plaintext) - plaintext_length);
    }
    TailscaleCryptoCompletion *completion = &reply->completion;
    completion->generation = generation;
    completion->sequence = sequence;
    completion->authenticated = authenticated;
    completion->reserved = 0;
    SifWriteBackDCache(reply, sizeof(*reply));

    // The completion is the final quadword of the reply.
    SifDmaTransfer_t transfer[] = {
        {.src = reply, .dest = (void *)(uintptr_t)iop_reply,
         .size = preview_only ? TAILSCALE_CRYPTO_IP_PREVIEW : sizeof(*reply)},
        {.src = completion, .dest = (void *)(uintptr_t)(iop_reply + offsetof(TailscaleCryptoReply, completion)),
         .size = sizeof(*completion)},
    };

    // Do not put a reply on the DMA queue after the loader has begun an IOP reset.
    for (unsigned int attempt = 0; attempt < MAILBOX_DMA_RETRIES; ++attempt) {
        int interrupts_enabled = DIntr();
        bool active = active_generation == generation;
        if (active && attempt == 0) {
            crypto_zero(request->key, sizeof(request->key));
            SifWriteBackDCache(request->key, sizeof(request->key));
        }
        int dma = active ? isceSifSetDma(&transfer[!authenticated], authenticated && preview_only ? 2 : 1) : 0;
        if (interrupts_enabled)
            EIntr();
        if (!active || dma != 0)
            break;
    }
}

bool tailscaleEeCryptoUseTcpWorker(bool enabled)
{
    int interrupts_enabled = DIntr();
    if (enabled && request_in_progress) {
        if (interrupts_enabled)
            EIntr();
        return false;
    }
    tcp_owns_polling = enabled;
    const bool wake = !enabled && waiting_for_session && active_generation != 0;
    if (wake)
        waiting_for_session = false;
    if (interrupts_enabled)
        EIntr();
    if (wake)
        WakeupThread(worker_thread);
    return true;
}

bool tailscaleEeCryptoPoll(TailscaleCryptoWorkspace *workspace, bool tcp_worker)
{
    int interrupts_enabled = DIntr();
    uint32_t generation = active_generation;
    if (generation == 0 || tcp_owns_polling != tcp_worker || request_in_progress) {
        if (interrupts_enabled)
            EIntr();
        return false;
    }

    if (last_generation != generation) {
        last_generation = generation;
        memset(last_sequence, 0, sizeof(last_sequence));
        next_slot = 0;
    }
    unsigned int slot = next_slot;
    const volatile TailscaleCryptoRequest *published = UNCACHED_SEG(&workspace->requests[slot]);
    uint32_t sequence = published->sequence;
    bool ready = sequence != 0 && published->generation == generation && last_sequence[slot] != sequence;
    // The IOP admits plaintext in receive order. While it is also relaying
    // TCP traffic, process a later DMA that arrived ahead of this slot.
    if (!ready && tcp_worker) {
        for (unsigned int offset = 1; offset < TAILSCALE_CRYPTO_SLOTS && !ready; ++offset) {
            slot = (next_slot + offset) % TAILSCALE_CRYPTO_SLOTS;
            published = UNCACHED_SEG(&workspace->requests[slot]);
            sequence = published->sequence;
            ready = sequence != 0 && published->generation == generation && last_sequence[slot] != sequence;
        }
    }
    if (ready) {
        last_sequence[slot] = sequence;
        next_slot = (next_slot + 1) % TAILSCALE_CRYPTO_SLOTS;
        request_in_progress = true;
    }
    if (interrupts_enabled)
        EIntr();
    if (ready) {
        completeCryptoRequest(workspace, slot, generation, sequence);
        request_in_progress = false;
    }
    return ready;
}

static void cryptoWorker(void *argument)
{
    TailscaleCryptoWorkspace *workspace = argument;
    const int thread_id = GetThreadId();
    unsigned int linger = 0;

    for (;;) {
        int interrupts_enabled = DIntr();
        bool wait = active_generation == 0 || tcp_owns_polling;
        waiting_for_session = wait;
        if (interrupts_enabled)
            EIntr();
        if (wait) {
            SleepThread();
            continue;
        }
        if (tailscaleEeCryptoPoll(workspace, false)) {
            linger = MAILBOX_LINGER_POLLS;
            continue;
        }

        if (SetAlarm(linger ? MAILBOX_ACTIVE_LINES : MAILBOX_IDLE_LINES,
                     wakeCryptoWorker, (void *)(intptr_t)thread_id) < 0) {
            // The game may need all alarm slots. The IOP will handle decryption.
            ExitThread();
        }
        if (linger)
            --linger;
        SleepThread();
    }
}

uint32_t tailscaleEeCryptoStart(TailscaleCryptoWorkspace *workspace, uint32_t *generation)
{
    static uint32_t next_generation;
    // If the reset preempted a decrypt, let the new IOP handle packets locally
    // until its next reset. It cannot reuse the EE slot the old worker owns.
    if (workspace == NULL || request_in_progress)
        return 0;

    ee_thread_status_t status;
    // The status record's program counter changes when the worker sleeps.
    if (worker_thread < 0 || ReferThreadStatus(worker_thread, &status) < 0 ||
        status.stack != workspace->stack || status.stack_size != sizeof(workspace->stack)) {
        ee_thread_t thread = {
            .func = cryptoWorker,
            .stack = workspace->stack,
            .stack_size = sizeof(workspace->stack),
            .gp_reg = &_gp,
            .initial_priority = MAILBOX_PRIORITY,
        };
        worker_thread = CreateThread(&thread);
        if (worker_thread < 0)
            return 0;
        worker_stack = workspace->stack;
        status.status = THS_DORMANT;
        waiting_for_session = false;
    }

    if (++next_generation == 0)
        ++next_generation;
    for (unsigned int i = 0; i < TAILSCALE_CRYPTO_SLOTS; ++i) {
        volatile TailscaleCryptoRequest *published = UNCACHED_SEG(&workspace->requests[i]);
        published->sequence = 0;
        published->generation = 0;
    }
    active_generation = next_generation;
    if (status.status == THS_DORMANT) {
        if (StartThread(worker_thread, workspace) < 0) {
            active_generation = 0;
            return 0;
        }
    } else if (waiting_for_session) {
        waiting_for_session = false;
        WakeupThread(worker_thread);
    }

    *generation = next_generation;
    return (uint32_t)(uintptr_t)workspace->requests;
}

void tailscaleEeCryptoPause(void)
{
    // Any reply queued before this store is ordered ahead of the reset packet.
    active_generation = 0;
}
