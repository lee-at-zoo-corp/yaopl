#ifndef OPL_EE_TAILSCALE_CRYPTO_H
#define OPL_EE_TAILSCALE_CRYPTO_H

#include <stdbool.h>
#include "../../modules/network/tailscale/ee_crypto.h"

uint32_t tailscaleEeCryptoStart(TailscaleCryptoWorkspace *workspace, uint32_t *generation);
void tailscaleEeCryptoPause(void);
bool tailscaleEeCryptoUseTcpWorker(bool enabled);
bool tailscaleEeCryptoPoll(TailscaleCryptoWorkspace *workspace, bool tcp_worker);

#endif
