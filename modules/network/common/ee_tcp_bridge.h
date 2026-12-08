#ifndef OPL_IOP_EE_TCP_BRIDGE_H
#define OPL_IOP_EE_TCP_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>

#include "ee_tcp.h"

int eeTcpBridgeSetRing(uint32_t address);
bool eeTcpBridgeActive(void);
bool eeTcpBridgeReceive(const void *packet, size_t length);
void eeTcpBridgeReceiveSlot(unsigned int slot, size_t length);
bool eeTcpBridgeSlotHeld(unsigned int slot);
void eeTcpBridgeFlush(void);
void eeTcpBridgeDrain(bool (*send)(const void *packet, unsigned int length));

#endif
