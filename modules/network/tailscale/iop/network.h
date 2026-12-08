#ifndef OPL_TAILSCALE_IOP_NETWORK_H
#define OPL_TAILSCALE_IOP_NETWORK_H
#define ERR_OK  0
#define ERR_MEM -1
#define ERR_RTE -4

#ifdef TAILSCALE_LEGACY_IP
#include <smstcpip.h>
typedef struct ip_addr TunnelAddress;
#define TUNNEL_NETIF_DEST struct ip_addr
#else
#include <ps2ip.h>
typedef ip4_addr_t TunnelAddress;
#define TUNNEL_NETIF_DEST const ip4_addr_t
#endif

#endif
