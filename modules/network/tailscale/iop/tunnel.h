#ifndef OPL_TAILSCALE_TUNNEL_H
#define OPL_TAILSCALE_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../peer.h"

bool tunnel_start(const TailscalePeer *config);
bool tunnel_use_derp(void);
void tunnel_stop(void);
void tunnel_poll(void);
bool tunnel_ready(void);
int tunnel_status(void);
void tunnel_handoff(TailscaleHandoff *handoff);
bool tunnel_enqueue(const void *packet, unsigned int length);
#ifdef TAILSCALE_LEGACY_IP
struct pbuf;
struct netif;
int tunnel_capture_frame(struct pbuf *buffer, const struct netif *netif);
void tunnel_flush_ip(void);
#endif

// The platform adapter binds the UDP socket and injects decrypted IP packets.
int tunnel_udp_open(void);
void tunnel_udp_close(int socket);
int tunnel_udp_read(int socket, void *packet, size_t length, TailscaleEndpoint *source);
int tunnel_udp_write(int socket, const void *packet, size_t length, const TailscaleEndpoint *destination);
void tunnel_receive_ip(const void *packet, size_t length);

#endif
