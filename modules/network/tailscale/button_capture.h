#ifndef OPL_TAILSCALE_BUTTON_CAPTURE_H
#define OPL_TAILSCALE_BUTTON_CAPTURE_H

#include <stdbool.h>
#include <stdint.h>

#include "blake2s.h"

typedef struct
{
    blake2s_ctx transcript;
    uint32_t last_ticks;
    unsigned int transitions;
    uint16_t buttons;
    bool armed;
} TailscaleButtonCapture;

void tailscale_buttons_start(TailscaleButtonCapture *capture);
// Feed valid, fresh controller reports with an active-high button mask.
void tailscale_buttons_sample(TailscaleButtonCapture *capture, uint32_t ticks, uint16_t buttons);
// Finishing clears the capture. A transcript digest carries no estimate of its entropy.
bool tailscale_buttons_finish(TailscaleButtonCapture *capture, uint8_t digest[32]);

#endif
