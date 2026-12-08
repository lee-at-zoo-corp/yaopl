#ifndef OPL_TAILSCALE_IOP_NETWORK_H
#define OPL_TAILSCALE_IOP_NETWORK_H
#define ERR_OK  0
#define ERR_MEM -1
#define ERR_RTE -4

#ifdef TAILSCALE_LEGACY_IP
#include <smstcpip.h>
typedef struct ip_addr TunnelAddress;
#define TUNNEL_NETIF_DEST struct ip_addr
#define TUNNEL_PBUF_RAW PBUF_RAW
#define TUNNEL_PBUF_RAM PBUF_RAM
#else
#include <ps2ip.h>
typedef ip4_addr_t TunnelAddress;
#define TUNNEL_NETIF_DEST const ip4_addr_t

// PS2SDK's public tcpip.h still uses the old pbuf enum ordinals, but
// ps2ip exports lwIP 2.2's pbuf_alloc directly. RAW is zero headroom.
// RAM allocates one contiguous buffer from the heap (allocation source zero).
#define LWIP_PBUF_STRUCT_DATA_CONTIGUOUS (1u << 7)
#define LWIP_PBUF_ALLOC_DATA_CONTIGUOUS  (1u << 9)
#define TUNNEL_PBUF_RAW ((pbuf_layer)0)
#define TUNNEL_PBUF_RAM ((pbuf_type)(LWIP_PBUF_STRUCT_DATA_CONTIGUOUS | LWIP_PBUF_ALLOC_DATA_CONTIGUOUS))
#endif

#endif
