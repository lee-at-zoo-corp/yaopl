#ifndef OPL_TAILSCALE_CONTROL_H
#define OPL_TAILSCALE_CONTROL_H

#include "noise.h"
#include "peer.h"

#define TAILSCALE_LOGIN_URL_SIZE 256
#define TAILSCALE_CONTROL_HOST   "controlplane.tailscale.com"

typedef struct
{
    // Return the number of bytes transferred. EOF or an error ends the session.
    int (*read)(void *context, void *buffer, size_t length);
    int (*write)(void *context, const void *buffer, size_t length);
    void *context;
} TailscaleStream;

typedef struct
{
    TailscaleNoise noise;
    TailscaleStream stream;
    uint32_t stream_id;
    bool authorized;
    bool received_h2;
    uint8_t disco_public[32];
    uint8_t underlay[4];
    uint8_t underlay_mask[4];
    uint16_t home_derp;
    size_t read_offset;
    size_t read_end;
    uint8_t record[TAILSCALE_NOISE_MAX_RECORD_SIZE];
    uint8_t plaintext[TAILSCALE_NOISE_MAX_RECORD_SIZE];
} TailscaleControl;

typedef enum {
    TAILSCALE_REGISTRATION_ERROR,
    TAILSCALE_REGISTRATION_LOGIN,
    TAILSCALE_REGISTRATION_PENDING,
    TAILSCALE_REGISTRATION_AUTHORIZED,
    TAILSCALE_REGISTRATION_EXPIRED,
    TAILSCALE_REGISTRATION_RETRY,
    TAILSCALE_REGISTRATION_DENIED,
} TailscaleRegistration;

typedef enum {
    TAILSCALE_ROUTE_UNAVAILABLE,
    TAILSCALE_ROUTE_REJECTED,
    TAILSCALE_ROUTE_FOUND,
} TailscaleRouteStatus;

// The stream is connected to the coordination server. Get server_public over authenticated HTTPS.
bool tailscale_control_start(TailscaleControl *control, TailscaleStream stream,
                             const uint8_t *machine_private, const uint8_t *ephemeral,
                             const uint8_t *server_public);
void tailscale_control_set_discovery(TailscaleControl *control, const uint8_t public_key[32],
                                    const uint8_t underlay[4], const uint8_t underlay_mask[4]);
void tailscale_control_set_home_derp(TailscaleControl *control, uint16_t region);
TailscaleRegistration tailscale_control_register(TailscaleControl *control, const uint8_t *node_public,
                                                 const char *followup, char login_url[TAILSCALE_LOGIN_URL_SIZE]);
// Read the device's IPv4 address from the initial network map.
bool tailscale_control_ipv4(TailscaleControl *control, const uint8_t *node_public, uint8_t address[4]);
// Recover a completed sign-in only if the server returns this exact node's authorized address.
bool tailscale_control_probe_ipv4(TailscaleControl *control, const uint8_t *node_public, uint8_t address[4]);
TailscaleRouteStatus tailscale_control_route(TailscaleControl *control, const uint8_t *node_public,
                                            const uint8_t remote[4], const char *hostname, TailscalePeer *peer);
bool tailscale_map_route(const uint8_t *response, size_t length, const uint8_t remote[4], TailscalePeer *peer);
bool tailscale_map_ipv4(const uint8_t *response, size_t length, uint8_t address[4]);
// The caller owns the underlying stream and closes it after cleanup.
void tailscale_control_close(TailscaleControl *control);
bool tailscale_login_url_valid(const char *url);

#endif
