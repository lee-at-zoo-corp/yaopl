#ifndef OPL_EE_TCP_LWIPOPTS_H
#define OPL_EE_TCP_LWIPOPTS_H

#include "../../modules/network/common/ee_tcp.h"

#define NO_SYS 1
#define LWIP_CALLBACK_API 1
#define LWIP_TCP 1
#define LWIP_UDP 0
#define LWIP_DHCP 0
#define LWIP_RAW 0
#define LWIP_STATS 0
#define LWIP_ARP 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0

// The EE worker is the sole owner of the TCP stack.
#define SYS_LIGHTWEIGHT_PROT 1
#define SYS_ARCH_DECL_PROTECT(level) ((void)0)
#define SYS_ARCH_PROTECT(level) ((void)0)
#define SYS_ARCH_UNPROTECT(level) ((void)0)

#define MEM_ALIGNMENT 4
#define MEM_SIZE (4 * 1024)
#define MEMP_NUM_PBUF 2
#define MEMP_NUM_TCP_PCB 1
#define MEMP_NUM_TCP_PCB_LISTEN 1
#define MEMP_NUM_TCP_SEG 4
#define PBUF_POOL_SIZE 1
#define PBUF_POOL_BUFSIZE EE_TCP_MTU
#define PBUF_LINK_HLEN 0
#define TCP_MSS (EE_TCP_MTU - 20 - 20) // Minimum IPv4 and TCP headers.
#define TCP_WND (32 * 1024)
#define TCP_SND_BUF (2 * TCP_MSS)
#define TCP_SND_QUEUELEN 4
#define TCP_QUEUE_OOSEQ 0
#define LWIP_NOASSERT 1
#endif
