#ifndef OPL_TAILSCALE_DERP_H
#define OPL_TAILSCALE_DERP_H

#include "tunnel.h"

bool derp_start(const TailscalePeer *config, const uint8_t node_public[32]);
void derp_stop(void);
bool derp_poll(void);
bool derp_ready(void);
bool derp_can_write(void);
int derp_read(void *packet, size_t capacity);
int derp_write(const void *packet, size_t length);

// The platform owns the asynchronous TCP connection and reports -2 while a connection or I/O would block.
void derp_tcp_init(void);
bool derp_tcp_start(const TailscaleRelay *relay);
int derp_tcp_connect(void);
void derp_tcp_cancel(void);
void derp_tcp_close(int socket);
int derp_tcp_read(int socket, void *data, size_t length);
int derp_tcp_write(int socket, const void *data, size_t length);

#endif
