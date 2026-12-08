#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <sifman.h>
#include <sysclib.h>
#include <sysmem.h>
#include <thbase.h>

#include "ee_smb_client.h"
#include "smb_protocol.h"
#include "smsutils.h"

#define EE_SMB_REQUEST_TIMEOUT_US (10u * 1000 * 1000)
#define EE_SMB_WAIT_US 250
static EeSmbRequest request __attribute__((aligned(SIF_DMA_ALIGNMENT)));
static volatile EeSmbCompletion completion __attribute__((aligned(SIF_DMA_ALIGNMENT)));
static uint8_t *staging;
static uint32_t ee_address, timeout_ticks;
static bool timed_out;

bool smbEeEnabled(void)
{
    return ee_address != 0;
}

int smb_EnableEeClient(uint32_t address)
{
    if (address == 0) {
        ee_address = 0;
        if (staging != NULL && !timed_out) {
            FreeSysMemory(staging);
            staging = NULL;
        }
        return 0;
    }
    if (timed_out || address < EE_TCP_SECTION_ADDRESS ||
        address > EE_TCP_SECTION_END - sizeof(request) || address % SIF_DMA_ALIGNMENT != 0)
        return -EINVAL;

    if (staging == NULL)
        staging = AllocSysMemory(ALLOC_FIRST, SMB_LARGE_READ_BYTES, NULL);
    if (staging == NULL)
        return -ENOMEM;

    iop_sys_clock_t timeout;
    USec2SysClock(EE_SMB_REQUEST_TIMEOUT_US, &timeout);
    timeout_ticks = timeout.lo;
    ee_address = address;
    request.completion = (uint32_t)(uintptr_t)&completion;
    request.destination = (uint32_t)(uintptr_t)staging;
    return 0;
}

static int submitRequest(unsigned int operation, unsigned int length)
{
    if (timed_out || ee_address == 0)
        return -EIO;
    request.operation = operation;
    request.length = length;
    if (++request.sequence == 0)
        ++request.sequence;

    unsigned int offset = operation == EE_SMB_LOGIN || operation == EE_SMB_OPEN
                              ? 0 : offsetof(EeSmbRequest, operation);
    SifDmaTransfer_t dma = {
        .src = (uint8_t *)&request + offset,
        .dest = (void *)(uintptr_t)(ee_address + offset),
        .size = sizeof(request) - offset,
    };
    iop_sys_clock_t started, now;
    GetSystemTime(&started);
    while (sceSifSetDma(&dma, 1) == 0) {
        GetSystemTime(&now);
        if (now.lo - started.lo >= timeout_ticks)
            return -ETIMEDOUT;
        DelayThread(EE_SMB_WAIT_US);
    }

    while (completion.sequence != request.sequence) {
        GetSystemTime(&now);
        if (now.lo - started.lo >= timeout_ticks) {
            // The EE can still DMA to these buffers. Keep them reserved until reset.
            timed_out = true;
            return -ETIMEDOUT;
        }
        DelayThread(EE_SMB_WAIT_US);
    }
    return completion.result;
}

int smbEeLogin(uint32_t server, uint16_t port, const char *username, const char *password, const char *share)
{
    if (timed_out)
        return -EIO;
    EeSmbLogin *login = &request.input.login;
    login->server = server;
    login->port = port;
    strncpy(login->username, username, sizeof(login->username) - 1);
    login->username[sizeof(login->username) - 1] = '\0';
    strncpy(login->password, password, sizeof(login->password) - 1);
    login->password[sizeof(login->password) - 1] = '\0';
    strncpy(login->share, share, sizeof(login->share) - 1);
    login->share[sizeof(login->share) - 1] = '\0';
    int result = submitRequest(EE_SMB_LOGIN, 0);
    if (!timed_out)
        memset(login, 0, sizeof(*login));
    return result;
}

int smbEeOpen(const char *path, uint8_t *fid, int write)
{
    if (timed_out)
        return -EIO;
    if (write || strlen(path) >= sizeof(request.input.path))
        return -EINVAL;
    strcpy(request.input.path, path);
    int result = submitRequest(EE_SMB_OPEN, 0);
    if (result < 0)
        return result;
    uint16_t file_id = result;
    memcpy(fid, &file_id, sizeof(file_id));
    return 1;
}

int smbEeClose(uint16_t fid)
{
    if (timed_out)
        return -EIO;
    request.fid = fid;
    return submitRequest(EE_SMB_CLOSE, 0);
}

int smbEeDisconnect(void)
{
    return submitRequest(EE_SMB_DISCONNECT, 0);
}

int smbEeRead(uint16_t fid, unsigned int sector, unsigned int sectors, void *buffer)
{
    if (timed_out)
        return -EIO;

    uint64_t offset = (uint64_t)sector * EE_SMB_SECTOR_BYTES;
    unsigned int total = sectors * EE_SMB_SECTOR_BYTES;
    uint8_t *destination = buffer;
    for (unsigned int done = 0; done < total;) {
        unsigned int length = total - done;
        if (length > SMB_LARGE_READ_BYTES)
            length = SMB_LARGE_READ_BYTES;
        request.offset_low = (uint32_t)offset;
        request.offset_high = (uint32_t)(offset >> 32);
        request.fid = fid;
        int received = submitRequest(EE_SMB_READ_DISC, length);
        if (received != length)
            return -EIO;
        memcpy(destination + done, staging, received);
        offset += received;
        done += received;
    }
    return total;
}
