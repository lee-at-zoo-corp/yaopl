#include "disco.h"

#include <string.h>

#include "crypto.h"
#include "nacl_box.h"
#include "wireguard-platform.h"
#include "x25519.h"

static const uint8_t magic[] = {'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
static const uint8_t ipv4_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

#define KEY_SIZE    32
#define NONCE_SIZE  24
#define BOX_TAG     16
#define BOX_OFFSET  (sizeof(magic) + KEY_SIZE + NONCE_SIZE)

static uint8_t own_public[KEY_SIZE] __attribute__((aligned(4)));
static uint8_t peer_public[KEY_SIZE];
static uint8_t shared[KEY_SIZE];
static bool enabled;

bool disco_start(const TailscalePeer *config)
{
    static const uint8_t zero[KEY_SIZE];
    disco_stop();
    if (memcmp(config->disco_private, zero, KEY_SIZE) == 0 ||
        memcmp(config->peer_disco, zero, KEY_SIZE) == 0)
        return false;

    memcpy(peer_public, config->peer_disco, KEY_SIZE);
    x25519_base(own_public, config->disco_private, 1);
    nacl_box_beforenm(shared, config->peer_disco, config->disco_private);
    enabled = true;
    return true;
}

void disco_stop(void)
{
    enabled = false;
    crypto_zero(shared, sizeof(shared));
}

const uint8_t *disco_open(uint8_t *packet, size_t *length)
{
    if (!enabled || *length < BOX_OFFSET + BOX_TAG + DISCO_HEADER_SIZE ||
        memcmp(packet, magic, sizeof(magic)) != 0 ||
        memcmp(packet + sizeof(magic), peer_public, sizeof(peer_public)) != 0)
        return NULL;

    const uint8_t *nonce = packet + sizeof(magic) + KEY_SIZE;
    uint8_t *decoded = packet + BOX_OFFSET + BOX_TAG;
    if (nacl_box_open_afternm(decoded, packet + BOX_OFFSET, *length - BOX_OFFSET, nonce, shared) != 0)
        return NULL;
    *length -= BOX_OFFSET + BOX_TAG;
    return decoded;
}

size_t disco_seal(uint8_t output[DISCO_MAX_OUTPUT], uint8_t type, const uint8_t *body, size_t length)
{
    uint8_t message[DISCO_MAX_OUTPUT - BOX_OFFSET - BOX_TAG];
    if (!enabled || length > sizeof(message) - DISCO_HEADER_SIZE)
        return 0;

    message[0] = type;
    message[1] = 0;
    memcpy(message + DISCO_HEADER_SIZE, body, length);
    memcpy(output, magic, sizeof(magic));
    memcpy(output + sizeof(magic), own_public, sizeof(own_public));
    uint8_t *nonce = output + sizeof(magic) + KEY_SIZE;
    wireguard_random_bytes(nonce, NONCE_SIZE);
    if (nacl_box_afternm(output + BOX_OFFSET, message, length + DISCO_HEADER_SIZE, nonce, shared) != 0)
        return 0;
    return BOX_OFFSET + BOX_TAG + DISCO_HEADER_SIZE + length;
}

bool disco_decode_endpoint(const uint8_t *input, TailscaleEndpoint *endpoint)
{
    uint16_t port = ((uint16_t)input[16] << 8) | input[17];
    const uint8_t *address = input + sizeof(ipv4_prefix);
    if (port == 0 || address[0] == 0 || address[0] >= 224 ||
        memcmp(input, ipv4_prefix, sizeof(ipv4_prefix)) != 0)
        return false;
    memcpy(endpoint->address, address, sizeof(endpoint->address));
    endpoint->port = port;
    return true;
}

void disco_encode_endpoint(uint8_t *output, const TailscaleEndpoint *endpoint)
{
    memcpy(output, ipv4_prefix, sizeof(ipv4_prefix));
    memcpy(output + sizeof(ipv4_prefix), endpoint->address, sizeof(endpoint->address));
    output[16] = endpoint->port >> 8;
    output[17] = endpoint->port;
}
