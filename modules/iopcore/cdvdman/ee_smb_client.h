#ifndef OPL_IOP_SMB_EE_CLIENT_H
#define OPL_IOP_SMB_EE_CLIENT_H

#include <stdbool.h>
#include "../../network/common/ee_smb.h"

int smb_EnableEeClient(uint32_t address);
bool smbEeEnabled(void);
int smbEeLogin(uint32_t server, uint16_t port, const char *username, const char *password, const char *share);
int smbEeOpen(const char *path, uint8_t *fid, int write);
int smbEeClose(uint16_t fid);
int smbEeDisconnect(void);
int smbEeRead(uint16_t fid, unsigned int sector, unsigned int sectors, void *buffer);

#endif
