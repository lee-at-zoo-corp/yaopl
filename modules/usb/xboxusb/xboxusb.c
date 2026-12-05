// Xbox GIP initialization and report mapping adapted from PS2 Launcher by Irfan Ahamed.
// https://github.com/Irfanlesnar/PS2-Launcher/tree/46bad5a4a469c51e45eb1ed879fe43c100b8cb7b/modules
// Licensed under the Academic Free License version 3.0.

#include "xboxusb.h"

#define XBOXONE_S_PID    0x02EA
#define GIP_INPUT_REPORT 0x20
#define GIP_INPUT_SIZE   18

static const struct
{
    u8 length;
    u8 bytes[7];
} init_packets[] = {
    {5, {0x05, 0x20, 0x00, 0x01, 0x00}},
    {5, {0x05, 0x20, 0x00, 0x0F, 0x06}}, // Xbox One S
    {7, {0x0A, 0x20, 0x00, 0x03, 0x00, 0x01, 0x14}},
    {6, {0x06, 0x20, 0x00, 0x02, 0x01, 0x00}},
};

int xboxusb_find_endpoints(int dev_id, UsbConfigDescriptor *config,
                           UsbEndpointDescriptor **input, UsbEndpointDescriptor **output)
{
    UsbInterfaceDescriptor *interface;
    UsbInterfaceDescriptor *next;
    UsbEndpointDescriptor *endpoint;
    int count;

    *input = NULL;
    *output = NULL;
    if (config == NULL)
        return 0;

    interface = UsbGetDeviceStaticDescriptor(dev_id, config, USB_DT_INTERFACE);
    // GIP gamepads expose their input and command pipes on the first interface.
    if (interface == NULL || interface->bLength < sizeof(*interface) ||
        interface->bInterfaceClass != 0xFF || interface->bInterfaceSubClass != 0x47 ||
        interface->bInterfaceProtocol != 0xD0)
        return 0;

    next = UsbGetDeviceStaticDescriptor(dev_id, interface, USB_DT_INTERFACE);
    endpoint = UsbGetDeviceStaticDescriptor(dev_id, interface, USB_DT_ENDPOINT);
    for (count = 0; count < interface->bNumEndpoints && endpoint != NULL; count++) {
        if (next != NULL && (u8 *)endpoint >= (u8 *)next)
            break;
        if (endpoint->bLength >= sizeof(*endpoint) && endpoint->bmAttributes == USB_ENDPOINT_XFER_INT) {
            if (endpoint->bEndpointAddress & USB_DIR_IN)
                *input = endpoint;
            else
                *output = endpoint;
        }
        endpoint = UsbGetDeviceStaticDescriptor(dev_id, endpoint, USB_DT_ENDPOINT);
    }

    return *input != NULL && *output != NULL;
}

static int read_u16(const u8 *bytes)
{
    return bytes[0] | (bytes[1] << 8);
}

static u8 translate_axis(const u8 *bytes, int invert)
{
    int value = (s16)read_u16(bytes);

    if (value > -12000 && value < 12000)
        value = 0;
    if (invert)
        value = -value;

    value = (value >> 8) + 128;
    return value > 255 ? 255 : value;
}

static void translate_input(const u8 *in, struct ds2report *out)
{
    static const u16 button_map[] = {
        0,
        0,
        DS2ButtonStart,
        DS2ButtonSelect,
        DS2ButtonCross,
        DS2ButtonCircle,
        DS2ButtonSquare,
        DS2ButtonTriangle,
        DS2ButtonUp,
        DS2ButtonDown,
        DS2ButtonLeft,
        DS2ButtonRight,
        DS2ButtonL1,
        DS2ButtonR1,
        DS2ButtonL3,
        DS2ButtonR3,
    };
    unsigned int bits = read_u16(in + 4);
    unsigned int lt = read_u16(in + 6);
    unsigned int rt = read_u16(in + 8);
    u16 buttons = 0;
    unsigned int bit;

    for (bit = 0; bit < sizeof(button_map) / sizeof(button_map[0]); bit++) {
        if (bits & (1u << bit))
            buttons |= button_map[bit];
    }
    if (lt)
        buttons |= DS2ButtonL2;
    if (rt)
        buttons |= DS2ButtonR2;

    out->nButtonState = ~buttons;
    out->LeftStickX = translate_axis(in + 10, 0);
    out->LeftStickY = translate_axis(in + 12, 1);
    out->RightStickX = translate_axis(in + 14, 0);
    out->RightStickY = translate_axis(in + 16, 1);
    out->PressureUp = (buttons & DS2ButtonUp) ? 0xFF : 0;
    out->PressureDown = (buttons & DS2ButtonDown) ? 0xFF : 0;
    out->PressureLeft = (buttons & DS2ButtonLeft) ? 0xFF : 0;
    out->PressureRight = (buttons & DS2ButtonRight) ? 0xFF : 0;
    out->PressureTriangle = (buttons & DS2ButtonTriangle) ? 0xFF : 0;
    out->PressureCircle = (buttons & DS2ButtonCircle) ? 0xFF : 0;
    out->PressureCross = (buttons & DS2ButtonCross) ? 0xFF : 0;
    out->PressureSquare = (buttons & DS2ButtonSquare) ? 0xFF : 0;
    out->PressureL1 = (buttons & DS2ButtonL1) ? 0xFF : 0;
    out->PressureR1 = (buttons & DS2ButtonR1) ? 0xFF : 0;
    out->PressureL2 = lt > 0x3FF ? 0xFF : (lt >> 2);
    out->PressureR2 = rt > 0x3FF ? 0xFF : (rt >> 2);
}

void xboxusb_reset(XboxUsbPad *pad)
{
    pad->generation = (pad->generation + 1) & 0x3FFFFFFF;
    pad->pending = 0;
    pad->received = 0;
    pad->init_step = 0;
}

void xboxusb_complete(XboxUsbPad *pad, unsigned int generation, int result, int bytes)
{
    if (generation == pad->generation) {
        pad->received = result == USB_RC_OK ? bytes : 0;
        pad->pending = 0;
    }
}

int xboxusb_poll(XboxUsbPad *pad, int input, int output, u16 product, struct ds2report *report,
                 sceUsbdDoneCallback complete, void *token)
{
    int updated = 0;
    int rc;
    unsigned int i;

    if (pad->pending)
        return 0;

    if (pad->received >= GIP_INPUT_SIZE && pad->input[0] == GIP_INPUT_REPORT) {
        translate_input(pad->input, report);
        updated = 1;
    }
    pad->received = 0;
    pad->pending = 1;

    if (pad->init_step == 1 && product != XBOXONE_S_PID)
        pad->init_step++;
    if (pad->init_step < sizeof(init_packets) / sizeof(init_packets[0])) {
        const unsigned int step = pad->init_step;
        for (i = 0; i < init_packets[step].length; i++)
            pad->init_packet[i] = init_packets[step].bytes[i];
        pad->init_packet[2] = step - (step > 1 && product != XBOXONE_S_PID);
        rc = sceUsbdTransferPipe(output, pad->init_packet, init_packets[step].length, NULL, complete, token);
        if (rc == USB_RC_OK)
            pad->init_step++;
    } else {
        rc = sceUsbdTransferPipe(input, pad->input, sizeof(pad->input), NULL, complete, token);
    }

    if (rc != USB_RC_OK)
        pad->pending = 0;
    return updated;
}
