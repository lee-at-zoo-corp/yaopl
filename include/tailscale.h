#ifndef OPL_TAILSCALE_H
#define OPL_TAILSCALE_H

#include <stdbool.h>
#include <stdint.h>

#include "../modules/network/tailscale/peer.h"

bool tailscaleActive(void);
bool tailscaleAddress(uint8_t address[4]);

typedef enum {
    TAILSCALE_IDENTITY_UNREADABLE,
    TAILSCALE_IDENTITY_MISSING,
    TAILSCALE_IDENTITY_READY,
} TailscaleIdentityStatus;

TailscaleIdentityStatus tailscaleIdentityStatus(void);

// Returns NULL on success or an error message.
// A seed is needed only when the settings device has no saved identity.
const char *tailscaleConnect(const uint8_t seed[32], bool (*show_login)(const char *url, unsigned int checks, const char *status),
                            void (*show_address_pending)(void));
bool tailscaleDisconnect(void);
bool tailscaleDisconnecting(void);

typedef enum {
    TAILSCALE_SMB_READY,
    TAILSCALE_SMB_CONTROL,
    TAILSCALE_SMB_PEER,
    TAILSCALE_SMB_TUNNEL,
    TAILSCALE_SMB_WIREGUARD,
} TailscaleSmbStatus;

TailscaleSmbStatus tailscaleSelectSmb(const uint8_t remote[4], uint16_t port);
TailscaleSmbStatus tailscaleSelectSmbHostname(const char *hostname, uint16_t port, uint8_t remote[4]);
bool tailscaleRetrySmbOverDerp(const uint8_t remote[4], uint16_t port);
bool tailscaleSmbReady(const uint8_t remote[4], uint16_t port);
bool tailscalePrepareGamePeer(const uint8_t remote[4], uint16_t port, TailscalePeer *peer);

#endif
