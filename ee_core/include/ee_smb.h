#ifndef OPL_EE_SMB_H
#define OPL_EE_SMB_H

#include "ee_tcp.h"

uint32_t EeSmbStart(void);
bool EeSmbPending(void);
void EeSmbService(void);

#endif
