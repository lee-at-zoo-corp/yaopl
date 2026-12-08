#ifndef OPL_TAILSCALE_PEER_H
#define OPL_TAILSCALE_PEER_H

#include <stdint.h>

#define TAILSCALE_RPC_ID       0x54534C45
#define TAILSCALE_RPC_START    1
#define TAILSCALE_RPC_STOP     2
#define TAILSCALE_RPC_STATUS   3
#define TAILSCALE_RPC_USE_DERP 4

#define TAILSCALE_RELAY_COUNT 2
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
} TailscalePeer;

#endif
