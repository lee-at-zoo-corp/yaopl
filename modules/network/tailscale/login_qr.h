#ifndef OPL_TAILSCALE_LOGIN_QR_H
#define OPL_TAILSCALE_LOGIN_QR_H

#include <stdbool.h>
#include <stdint.h>

#include "qrcodegen.h"

#define TAILSCALE_LOGIN_QR_VERSION 12

typedef struct
{
    uint8_t matrix[qrcodegen_BUFFER_LEN_FOR_VERSION(TAILSCALE_LOGIN_QR_VERSION)];
} TailscaleLoginQr;

bool tailscale_login_qr_encode(TailscaleLoginQr *qr, const char *url);
// The dimensions and coordinates include the four-module quiet zone.
int tailscale_login_qr_size(const TailscaleLoginQr *qr);
bool tailscale_login_qr_black(const TailscaleLoginQr *qr, int x, int y);

#endif
