#ifndef OPL_SMB_PROTOCOL_H
#define OPL_SMB_PROTOCOL_H

#include <tamtypes.h>
#include "../common/oplsmb.h"

#define SMB_SMALL_READ_BYTES 8192
#define SMB_LARGE_READ_BYTES (60 * 1024)

typedef int (*SmbReadSink)(void *destination, int length);

int smbTransportSend(const void *data, int length);
int smbTransportReceive(void *data, int length);

int smbProtocolLogin(const char *username, const char *password, const char *share, OplSmbPwHashFunc_t hash_password);
int smbProtocolOpen(const char *filename, u8 *fid, int write);
int smbProtocolClose(int fid);
int smbProtocolRead(u16 fid, u32 offset_low, u32 offset_high, void *data, int length, SmbReadSink sink);
int smbProtocolWrite(u16 fid, u32 offset_low, u32 offset_high, void *data, int length);
int smbProtocolReadSize(int allow_large);
void smbProtocolDisableLargeReads(void);

#endif
