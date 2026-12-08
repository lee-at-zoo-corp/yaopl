// Noise IK handshake adapted from MicroLink by Cameron Malone (MIT).
// See LICENSE-MicroLink for the license.

#include "noise.h"

#include <string.h>

#include "blake2s.h"
#include "chacha20poly1305.h"
#include "crypto.h"
#include "x25519.h"

#define KEY_SIZE               TAILSCALE_NOISE_KEY_SIZE
#define TAG_SIZE               16
#define CONTROL_VERSION        131
#define CONTROL_VERSION_STRING "131"
#define RECORD_HEADER_SIZE     3
#define RESPONSE_TYPE          2
#define RECORD_TYPE            4

static void mix_hash(uint8_t hash[KEY_SIZE], const uint8_t *data, size_t length)
{
    blake2s_ctx ctx;
    blake2s_init(&ctx, KEY_SIZE, NULL, 0);
    blake2s_update(&ctx, hash, KEY_SIZE);
    blake2s_update(&ctx, data, length);
    blake2s_final(&ctx, hash);
}

static void hmac_blake2s(uint8_t out[KEY_SIZE], const uint8_t key[KEY_SIZE],
                         const uint8_t *data, size_t length)
{
    uint8_t block[BLAKE2S_BLOCK_SIZE];
    uint8_t inner[KEY_SIZE];
    blake2s_ctx ctx;

    memset(block, 0x36, sizeof(block));
    for (unsigned int i = 0; i < KEY_SIZE; i++)
        block[i] ^= key[i];

    blake2s_init(&ctx, KEY_SIZE, NULL, 0);
    blake2s_update(&ctx, block, sizeof(block));
    blake2s_update(&ctx, data, length);
    blake2s_final(&ctx, inner);

    for (unsigned int i = 0; i < sizeof(block); i++)
        block[i] ^= 0x36 ^ 0x5c;

    blake2s_init(&ctx, KEY_SIZE, NULL, 0);
    blake2s_update(&ctx, block, sizeof(block));
    blake2s_update(&ctx, inner, KEY_SIZE);
    blake2s_final(&ctx, out);
    crypto_zero(&ctx, sizeof(ctx));
    crypto_zero(block, sizeof(block));
    crypto_zero(inner, sizeof(inner));
}

static void derive_keys(const uint8_t chain_key[KEY_SIZE], const uint8_t *input, size_t length,
                        uint8_t first[KEY_SIZE], uint8_t second[KEY_SIZE])
{
    uint8_t extracted[KEY_SIZE];
    uint8_t next[KEY_SIZE + 1];
    const uint8_t one = 1;

    hmac_blake2s(extracted, chain_key, input, length);
    hmac_blake2s(first, extracted, &one, sizeof(one));
    memcpy(next, first, KEY_SIZE);
    next[KEY_SIZE] = 2;
    hmac_blake2s(second, extracted, next, sizeof(next));
    crypto_zero(extracted, sizeof(extracted));
    crypto_zero(next, sizeof(next));
}

static bool mix_shared_key(TailscaleNoise *noise, uint8_t key[KEY_SIZE],
                           const uint8_t private_key[KEY_SIZE], const uint8_t public_key[KEY_SIZE])
{
    uint8_t shared[KEY_SIZE];
    // The reference X25519 reads the peer coordinate as 32-bit words.
    uint32_t aligned_public[KEY_SIZE / sizeof(uint32_t)];
    memcpy(aligned_public, public_key, sizeof(aligned_public));
    bool valid = x25519(shared, private_key, (const uint8_t *)aligned_public, 1) == 0;

    if (valid)
        derive_keys(noise->chain_key, shared, sizeof(shared), noise->chain_key, key);

    crypto_zero(shared, sizeof(shared));
    return valid;
}

void tailscale_noise_close(TailscaleNoise *noise)
{
    crypto_zero(noise, sizeof(*noise));
}

bool tailscale_noise_start(TailscaleNoise *noise, const uint8_t *private_key,
                           const uint8_t *ephemeral, const uint8_t *server_public)
{
    static const char protocol[] = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
    static const char prologue[] = "Tailscale Control Protocol v" CONTROL_VERSION_STRING;
    static const uint8_t zero_key[KEY_SIZE] = {0};

    tailscale_noise_close(noise);
    if (crypto_equal(private_key, zero_key, sizeof(zero_key)) ||
        crypto_equal(ephemeral, zero_key, sizeof(zero_key)) ||
        crypto_equal(private_key, ephemeral, KEY_SIZE) ||
        crypto_equal(server_public, zero_key, sizeof(zero_key)))
        return false;

    memcpy(noise->private_key, private_key, KEY_SIZE);
    memcpy(noise->ephemeral, ephemeral, KEY_SIZE);
    memcpy(noise->server_public, server_public, KEY_SIZE);

    blake2s(noise->hash, KEY_SIZE, NULL, 0, protocol, sizeof(protocol) - 1);
    memcpy(noise->chain_key, noise->hash, KEY_SIZE);
    mix_hash(noise->hash, (const uint8_t *)prologue, sizeof(prologue) - 1);
    mix_hash(noise->hash, noise->server_public, KEY_SIZE);
    noise->phase = TAILSCALE_NOISE_START;
    return true;
}

bool tailscale_noise_write_initiation(TailscaleNoise *noise, uint8_t *output, size_t capacity)
{
    uint8_t key[KEY_SIZE];
    uint8_t local_public[KEY_SIZE];
    if (noise->phase != TAILSCALE_NOISE_START || capacity < TAILSCALE_NOISE_INITIATION_SIZE)
        return false;

    uint8_t *ephemeral_public = output + 5;
    uint8_t *encrypted_static = ephemeral_public + KEY_SIZE;
    uint8_t *tag = encrypted_static + KEY_SIZE + TAG_SIZE;
    x25519_base(ephemeral_public, noise->ephemeral, 1);
    mix_hash(noise->hash, ephemeral_public, KEY_SIZE);
    if (!mix_shared_key(noise, key, noise->ephemeral, noise->server_public))
        goto fail;

    x25519_base(local_public, noise->private_key, 1);
    chacha20poly1305_encrypt(encrypted_static, local_public, KEY_SIZE, noise->hash, KEY_SIZE, 0, key);
    mix_hash(noise->hash, encrypted_static, KEY_SIZE + TAG_SIZE);

    if (!mix_shared_key(noise, key, noise->private_key, noise->server_public))
        goto fail;

    chacha20poly1305_encrypt(tag, NULL, 0, noise->hash, KEY_SIZE, 0, key);
    mix_hash(noise->hash, tag, TAG_SIZE);
    crypto_zero(key, sizeof(key));
    output[0] = CONTROL_VERSION >> 8;
    output[1] = CONTROL_VERSION & 0xff;
    output[2] = 1;
    output[3] = 0;
    output[4] = TAILSCALE_NOISE_INITIATION_SIZE - 5;
    noise->phase = TAILSCALE_NOISE_WAITING;
    return true;

fail:
    crypto_zero(key, sizeof(key));
    crypto_zero(output, TAILSCALE_NOISE_INITIATION_SIZE);
    tailscale_noise_close(noise);
    return false;
}

bool tailscale_noise_read_response(TailscaleNoise *noise, const uint8_t *response, size_t length)
{
    uint8_t key[KEY_SIZE];

    if (noise->phase != TAILSCALE_NOISE_WAITING)
        return false;

    if (length != TAILSCALE_NOISE_RESPONSE_SIZE || response[0] != RESPONSE_TYPE ||
        response[1] != 0 || response[2] != KEY_SIZE + TAG_SIZE)
        goto fail;

    const uint8_t *peer_ephemeral = response + RECORD_HEADER_SIZE;
    const uint8_t *tag = peer_ephemeral + KEY_SIZE;
    mix_hash(noise->hash, peer_ephemeral, KEY_SIZE);
    if (!mix_shared_key(noise, key, noise->ephemeral, peer_ephemeral) ||
        !mix_shared_key(noise, key, noise->private_key, peer_ephemeral) ||
        !chacha20poly1305_decrypt(NULL, tag, TAG_SIZE, noise->hash, KEY_SIZE, 0, key))
        goto fail;

    mix_hash(noise->hash, tag, TAG_SIZE);
    derive_keys(noise->chain_key, NULL, 0, noise->send_key, noise->receive_key);
    crypto_zero(key, sizeof(key));
    crypto_zero(noise->chain_key, sizeof(noise->chain_key));
    crypto_zero(noise->ephemeral, sizeof(noise->ephemeral));
    crypto_zero(noise->private_key, sizeof(noise->private_key));
    noise->phase = TAILSCALE_NOISE_READY;
    return true;

fail:
    crypto_zero(key, sizeof(key));
    tailscale_noise_close(noise);
    return false;
}

int tailscale_noise_seal(TailscaleNoise *noise, const uint8_t *plaintext, size_t length,
                         uint8_t *record, size_t capacity)
{
    if (noise->phase != TAILSCALE_NOISE_READY)
        return -1;
    if (noise->send_nonce == UINT64_MAX) {
        tailscale_noise_close(noise);
        return -1;
    }
    if (length > TAILSCALE_NOISE_MAX_RECORD_SIZE - RECORD_HEADER_SIZE - TAG_SIZE ||
        capacity < length + RECORD_HEADER_SIZE + TAG_SIZE)
        return -1;

    size_t encrypted_size = length + TAG_SIZE;
    record[0] = RECORD_TYPE;
    record[1] = encrypted_size >> 8;
    record[2] = encrypted_size;
    // The reference AEAD takes a little-endian counter. TS2021 encodes it in big-endian.
    chacha20poly1305_encrypt(record + RECORD_HEADER_SIZE, plaintext, length, NULL, 0,
                             __builtin_bswap64(noise->send_nonce), noise->send_key);
    noise->send_nonce++;
    return encrypted_size + RECORD_HEADER_SIZE;
}

int tailscale_noise_open(TailscaleNoise *noise, const uint8_t *record, size_t length,
                         uint8_t *plaintext, size_t capacity)
{
    if (noise->phase != TAILSCALE_NOISE_READY)
        return -1;
    if (noise->receive_nonce == UINT64_MAX || length < RECORD_HEADER_SIZE + TAG_SIZE ||
        length > TAILSCALE_NOISE_MAX_RECORD_SIZE || record[0] != RECORD_TYPE ||
        (size_t)((record[1] << 8) | record[2]) != length - RECORD_HEADER_SIZE)
        goto fail;

    size_t plaintext_size = length - RECORD_HEADER_SIZE - TAG_SIZE;
    if (capacity < plaintext_size)
        return -1;

    if (!chacha20poly1305_decrypt(plaintext, record + RECORD_HEADER_SIZE, length - RECORD_HEADER_SIZE, NULL, 0,
                                  __builtin_bswap64(noise->receive_nonce), noise->receive_key))
        goto fail;

    noise->receive_nonce++;
    return plaintext_size;

fail:
    tailscale_noise_close(noise);
    return -1;
}

bool tailscale_noise_ready(const TailscaleNoise *noise)
{
    return noise->phase == TAILSCALE_NOISE_READY;
}
