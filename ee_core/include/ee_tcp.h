#ifndef OPL_EE_TCP_H
#define OPL_EE_TCP_H

#include <stdbool.h>
#include "../../modules/network/common/ee_tcp.h"

typedef struct
{
    uint32_t local;
    uint32_t netmask;
    uint32_t gateway;
    uint16_t source_port;
    uint8_t receive_slots;
    bool manual;
    void *link_context;
    bool (*claim_link)(bool enable);
    void (*poll_link)(void *context);
    const void *(*receive_slot)(void *context, unsigned int slot);
    bool (*pending)(void);
    void (*service)(void);
} EeTcpConfig;

typedef struct
{
    int id;
    uint32_t started;
} EeTcpDma;

uint32_t EeTcpReceiveRing(void);
bool EeTcpStart(uint32_t ring, const EeTcpConfig *config);
void EeTcpPause(void);
bool EeTcpIsManual(void);
bool EeTcpStartWorker(void);
int EeTcpConnect(uint32_t address, uint16_t port);
int EeTcpClose(void);
int EeTcpSend(const void *data, unsigned int length);
int EeTcpReceive(void *data, unsigned int length);
bool EeTcpValidIopBuffer(uint32_t address, unsigned int length);
bool EeTcpStartDmaToIop(void *source, uint32_t destination, unsigned int length, EeTcpDma *dma);
bool EeTcpWaitForDma(const EeTcpDma *dma);
bool EeTcpDmaToIop(void *source, uint32_t destination, unsigned int length);

#endif
