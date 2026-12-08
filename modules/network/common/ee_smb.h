#ifndef OPL_EE_SMB_MAILBOX_H
#define OPL_EE_SMB_MAILBOX_H

#include <stddef.h>
#include "ee_tcp.h"

#define EE_SMB_PATH_BYTES 256u
#define EE_SMB_SECTOR_BYTES 2048u

enum EeSmbOperation {
    EE_SMB_LOGIN = 1,
    EE_SMB_OPEN,
    EE_SMB_CLOSE,
    EE_SMB_DISCONNECT,
    EE_SMB_READ_DISC,
};

typedef struct
{
    uint32_t server;
    uint16_t port;
    char username[36];
    char password[48];
    char share[EE_SMB_PATH_BYTES];
} EeSmbLogin;

typedef struct
{
    union {
        EeSmbLogin login;
        char path[EE_SMB_PATH_BYTES];
        uint8_t aligned[SIF_DMA_ROUND_UP(sizeof(EeSmbLogin))];
    } input;
    uint32_t operation;
    uint32_t destination;
    uint32_t completion;
    uint32_t length;
    uint32_t offset_low;
    uint32_t offset_high;
    uint16_t fid;
    uint16_t reserved;
    uint32_t sequence;
} EeSmbRequest;

typedef struct
{
    int32_t result;
    uint32_t reserved[2];
    uint32_t sequence;
} EeSmbCompletion;

_Static_assert(offsetof(EeSmbRequest, operation) % SIF_DMA_ALIGNMENT == 0, "The command header can be sent independently");
_Static_assert(sizeof(EeSmbRequest) % SIF_DMA_ALIGNMENT == 0, "Commands must end on a SIF boundary");
_Static_assert(sizeof(EeSmbCompletion) == SIF_DMA_ALIGNMENT, "Command completions occupy a SIF quadword");

#endif
