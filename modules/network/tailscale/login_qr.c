#include "login_qr.h"

#include "control.h"

#define QUIET_ZONE 4

bool tailscale_login_qr_encode(TailscaleLoginQr *qr, const char *url)
{
    uint8_t workspace[sizeof(qr->matrix)];
    qr->matrix[0] = 0;

    return tailscale_login_url_valid(url) &&
           qrcodegen_encodeText(url, workspace, qr->matrix, qrcodegen_Ecc_MEDIUM,
                                qrcodegen_VERSION_MIN, TAILSCALE_LOGIN_QR_VERSION,
                                qrcodegen_Mask_AUTO, true);
}

int tailscale_login_qr_size(const TailscaleLoginQr *qr)
{
    return qr->matrix[0] != 0 ? qrcodegen_getSize(qr->matrix) + 2 * QUIET_ZONE : 0;
}

bool tailscale_login_qr_black(const TailscaleLoginQr *qr, int x, int y)
{
    int size = tailscale_login_qr_size(qr);
    return x >= QUIET_ZONE && y >= QUIET_ZONE && x < size - QUIET_ZONE && y < size - QUIET_ZONE &&
           qrcodegen_getModule(qr->matrix, x - QUIET_ZONE, y - QUIET_ZONE);
}
