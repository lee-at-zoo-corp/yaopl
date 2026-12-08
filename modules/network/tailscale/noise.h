#ifndef OPL_TAILSCALE_NOISE_H
#define OPL_TAILSCALE_NOISE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TAILSCALE_NOISE_KEY_SIZE        32
#define TAILSCALE_NOISE_INITIATION_SIZE 101
#define TAILSCALE_NOISE_RESPONSE_SIZE   51
#define TAILSCALE_NOISE_MAX_RECORD_SIZE 4096

typedef enum {
    TAILSCALE_NOISE_CLOSED,
    TAILSCALE_NOISE_START,
    TAILSCALE_NOISE_WAITING,
    TAILSCALE_NOISE_READY,
} TailscaleNoisePhase;

typedef struct
{
    uint8_t hash[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t chain_key[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t private_key[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t ephemeral[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t server_public[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t send_key[TAILSCALE_NOISE_KEY_SIZE];
    uint8_t receive_key[TAILSCALE_NOISE_KEY_SIZE];
    uint64_t send_nonce;
    uint64_t receive_nonce;
    TailscaleNoisePhase phase;
} TailscaleNoise;

// Both private keys must come from a cryptographic RNG. Use a fresh ephemeral key per attempt.
bool tailscale_noise_start(TailscaleNoise *noise, const uint8_t *private_key,
                           const uint8_t *ephemeral, const uint8_t *server_public);
bool tailscale_noise_write_initiation(TailscaleNoise *noise, uint8_t *output, size_t capacity);
// Read the complete response, including the three-byte Noise header.
bool tailscale_noise_read_response(TailscaleNoise *noise, const uint8_t *response, size_t length);
// Return bytes written, or -1. Use separate input and output buffers.
int tailscale_noise_seal(TailscaleNoise *noise, const uint8_t *plaintext, size_t length,
                         uint8_t *record, size_t capacity);
int tailscale_noise_open(TailscaleNoise *noise, const uint8_t *record, size_t length,
                         uint8_t *plaintext, size_t capacity);
bool tailscale_noise_ready(const TailscaleNoise *noise);
void tailscale_noise_close(TailscaleNoise *noise);

#endif
