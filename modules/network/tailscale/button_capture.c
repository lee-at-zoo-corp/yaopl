#include "button_capture.h"

#include "crypto.h"

void tailscale_buttons_start(TailscaleButtonCapture *capture)
{
    static const char label[] = "YAOPL controller transcript v1";

    crypto_zero(capture, sizeof(*capture));
    blake2s_init(&capture->transcript, 32, NULL, 0);
    blake2s_update(&capture->transcript, label, sizeof(label) - 1);
}

void tailscale_buttons_sample(TailscaleButtonCapture *capture, uint32_t ticks, uint16_t buttons)
{
    if (!capture->armed) {
        if (buttons == 0) {
            capture->armed = true;
            capture->last_ticks = ticks;
        }
        return;
    }

    if (buttons == capture->buttons)
        return;

    uint32_t interval = ticks - capture->last_ticks;
    const uint8_t event[] = {
        interval,
        interval >> 8,
        interval >> 16,
        interval >> 24,
        buttons,
        buttons >> 8,
    };
    blake2s_update(&capture->transcript, event, sizeof(event));
    capture->last_ticks = ticks;
    capture->buttons = buttons;
    capture->transitions++;
}

bool tailscale_buttons_finish(TailscaleButtonCapture *capture, uint8_t digest[32])
{
    bool has_input = capture->transitions != 0;
    if (has_input)
        blake2s_final(&capture->transcript, digest);
    else
        crypto_zero(digest, 32);

    crypto_zero(capture, sizeof(*capture));
    return has_input;
}
