#ifndef OPL_TAILSCALE_PEER_H
#define OPL_TAILSCALE_PEER_H

#include <stdint.h>
#include <string.h>

#define TAILSCALE_RPC_ID           0x54534C45
#define TAILSCALE_RPC_START        1
#define TAILSCALE_RPC_STOP         2
#define TAILSCALE_RPC_STATUS       3
#define TAILSCALE_RPC_USE_DERP     4
#define TAILSCALE_RPC_HANDOFF      5
#define TAILSCALE_RPC_EE_TCP       6

#define TAILSCALE_RELAY_COUNT 2
#define TAILSCALE_MTU        1280
#ifndef TAILSCALE_UDP_PORT
#define TAILSCALE_UDP_PORT    41641
#endif
#define TAILSCALE_STATUS_DIRECT 1
#define TAILSCALE_STATUS_DERP   2
// Progress only. Existing RPC clients treat positive statuses as tunnel ready.
#define TAILSCALE_STATUS_DERP_CONNECTED (-10)
// Includes local TLS work on the IOP and failover between relay servers.
#define TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS 60

typedef struct
{
    char host[64];
    char certificate[64];
    uint8_t ipv4[4];
    uint16_t port;
} TailscaleRelay;

typedef struct
{
    uint8_t address[4];
    uint16_t port;
} TailscaleEndpoint;

typedef struct
{
    uint32_t unix_time;
    int32_t status;
    TailscaleEndpoint direct;
    uint8_t force_derp;
    uint8_t reserved;
} TailscaleHandoff;

_Static_assert(sizeof(TailscaleHandoff) == 16, "The Tailscale handoff is one SIF DMA block");

typedef struct TailscalePeer
{
    uint8_t node_private[32];
    uint8_t peer_public[32];
    uint8_t disco_private[32];
    uint8_t peer_disco[32];
    uint8_t random_seed[32];
    uint8_t local[4];
    uint8_t remote[4];
    uint8_t underlay[4];
    uint8_t endpoint[4];
    uint16_t endpoint_port;
    TailscaleEndpoint alternate_endpoint;
    uint16_t smb_port;
    uint32_t unix_time;
    uint16_t derp_region;
    uint8_t prefer_derp;
    uint8_t force_derp;
    TailscaleRelay relays[TAILSCALE_RELAY_COUNT];
    uint32_t ee_crypto_request;
    uint32_t ee_crypto_generation;
} TailscalePeer;

static inline void tailscaleApplyHandoff(TailscalePeer *peer, const TailscaleHandoff *handoff)
{
    if (handoff->unix_time > peer->unix_time)
        peer->unix_time = handoff->unix_time;
    if (handoff->status > 0)
        peer->prefer_derp = handoff->status == TAILSCALE_STATUS_DERP;
    if (handoff->force_derp)
        peer->force_derp = 1;

    if (handoff->direct.port == 0)
        return;

    uint32_t previous_address, active_address;
    memcpy(&previous_address, peer->endpoint, sizeof(previous_address));
    memcpy(&active_address, handoff->direct.address, sizeof(active_address));
    if (handoff->direct.port == peer->endpoint_port && previous_address == active_address)
        return;

    // Probe the working endpoint first and keep the map endpoint as a fallback.
    if (peer->endpoint_port != 0) {
        peer->alternate_endpoint.port = peer->endpoint_port;
        memcpy(peer->alternate_endpoint.address, peer->endpoint, sizeof(peer->endpoint));
    }
    peer->endpoint_port = handoff->direct.port;
    memcpy(peer->endpoint, handoff->direct.address, sizeof(peer->endpoint));
}

#endif
