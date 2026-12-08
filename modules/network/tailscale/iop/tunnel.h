#ifndef OPL_TAILSCALE_TUNNEL_H
#define OPL_TAILSCALE_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../peer.h"

#define TAILSCALE_MTU 1280

bool tunnel_start(const TailscalePeer *config);
bool tunnel_use_derp(void);
void tunnel_stop(void);
void tunnel_poll(void);
bool tunnel_ready(void);
int tunnel_status(void);
bool tunnel_enqueue(const void *packet, unsigned int length);

// The platform adapter binds the UDP socket and injects decrypted IP packets.
int tunnel_udp_open(void);
void tunnel_udp_close(int socket);
int tunnel_udp_read(int socket, void *packet, size_t length, TailscaleEndpoint *source);
int tunnel_udp_write(int socket, const void *packet, size_t length, const TailscaleEndpoint *destination);
void tunnel_receive_ip(const void *packet, size_t length);

#endif
