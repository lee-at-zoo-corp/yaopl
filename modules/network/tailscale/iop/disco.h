#ifndef OPL_TAILSCALE_DISCO_H
#define OPL_TAILSCALE_DISCO_H

#include "tunnel.h"

#define DISCO_HEADER_SIZE 2
#define DISCO_TXID_SIZE   12
#define DISCO_ADDRESS_SIZE 18
#define DISCO_MAX_OUTPUT  124
#define DISCO_PING        1
#define DISCO_PONG        2
#define DISCO_CALL_ME     3

bool disco_start(const TailscalePeer *config);
void disco_stop(void);
const uint8_t *disco_open(uint8_t *packet, size_t *length);
size_t disco_seal(uint8_t output[DISCO_MAX_OUTPUT], uint8_t type, const uint8_t *body, size_t length);
bool disco_decode_endpoint(const uint8_t *input, TailscaleEndpoint *endpoint);
void disco_encode_endpoint(uint8_t *output, const TailscaleEndpoint *endpoint);

#endif
