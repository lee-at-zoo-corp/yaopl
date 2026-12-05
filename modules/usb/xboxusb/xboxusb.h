#ifndef OPL_XBOXUSB_H
#define OPL_XBOXUSB_H

#include <types.h>
#include <usbd.h>
#include <ds34common.h>

typedef struct
{
    unsigned int generation;
    volatile int pending;
    int received;
    u8 init_step;
    u8 init_packet[7] __attribute__((aligned(4)));
    u8 input[64] __attribute__((aligned(4)));
} XboxUsbPad;

int xboxusb_find_endpoints(int dev_id, UsbConfigDescriptor *config,
                           UsbEndpointDescriptor **input, UsbEndpointDescriptor **output);
void xboxusb_reset(XboxUsbPad *pad);
void xboxusb_complete(XboxUsbPad *pad, unsigned int generation, int result, int bytes);
int xboxusb_poll(XboxUsbPad *pad, int input, int output, u16 product, struct ds2report *report,
                 sceUsbdDoneCallback complete, void *token);

#endif
