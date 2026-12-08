#ifndef OPL_TAILSCALE_IOP_EE_CRYPTO_CLIENT_H
#define OPL_TAILSCALE_IOP_EE_CRYPTO_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool tailscaleEeCryptoConfigure(uint32_t request, uint32_t generation);
bool tailscaleEeCryptoAvailable(void);
bool tailscaleEeCryptoStage(unsigned int slot, const uint8_t *input, size_t offset, size_t length,
                            uint64_t nonce, const uint8_t key[32], bool preview_only);
void tailscaleEeCryptoSubmit(unsigned int first, unsigned int count);
const uint8_t *tailscaleEeCryptoCollect(unsigned int slot, uint8_t *local_plaintext);

#endif
