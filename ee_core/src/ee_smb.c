#include <errno.h>
#include <kernel.h>
#include <sifcmd.h>
#include <string.h>

#include "ee_smb.h"
#include "../../modules/network/common/ee_smb.h"
#include "../../modules/iopcore/cdvdman/smb_protocol.h"
#include "../../modules/network/smbinit/smbauth.h"

#define EE_SMB_STAGE_BYTES (2u * EE_SMB_SECTOR_BYTES)

static EeSmbRequest request __attribute__((aligned(64)));
static EeSmbCompletion completion __attribute__((aligned(64)));
static uint8_t stage[2][EE_SMB_STAGE_BYTES] __attribute__((aligned(64)));
static volatile bool active;
static volatile uint32_t sequence;

int smbTransportSend(const void *data, int length)
{
    const uint8_t *bytes = data;
    while (length > 0) {
        unsigned int size = length > EE_TCP_MTU ? EE_TCP_MTU : length;
        int sent = EeTcpSend(bytes, size);
        if (sent <= 0)
            return -EIO;
        bytes += sent;
        length -= sent;
    }
    return bytes - (const uint8_t *)data;
}

int smbTransportReceive(void *data, int length)
{
    uint8_t *bytes = data;
    while (length > 0) {
        int received = EeTcpReceive(bytes, length);
        if (received <= 0)
            return -EIO;
        bytes += received;
        length -= received;
    }
    return bytes - (uint8_t *)data;
}

static int receiveDisc(void *destination, int length)
{
    // Disc data goes into the IOP staging buffer in sector-aligned transfers.
    // Consume an invalid short read so any subsequent SMB reply stays framed.
    bool aligned = length % EE_SMB_SECTOR_BYTES == 0;
    uint32_t address = (uint32_t)(uintptr_t)destination;
    EeTcpDma dma = {0};
    unsigned int buffer = 0;
    for (int delivered = 0; delivered < length;) {
        int size = length - delivered;
        if (size > EE_SMB_STAGE_BYTES)
            size = EE_SMB_STAGE_BYTES;

        // Fill the other buffer while SIF reads the previous one. Drain even
        // if the receive failed so the next request can reuse either buffer.
        int received = smbTransportReceive(stage[buffer], size);
        if (dma.id != 0 && !EeTcpWaitForDma(&dma))
            return -EIO;
        if (received != size ||
            (aligned && !EeTcpStartDmaToIop(stage[buffer], address + delivered, size, &dma)))
            return -EIO;
        delivered += size;
        buffer ^= 1;
    }
    return dma.id == 0 || EeTcpWaitForDma(&dma) ? length : -EIO;
}

static int runRequest(void)
{
    switch (request.operation) {
        case EE_SMB_LOGIN: {
            EeSmbLogin *login = &request.input.login;
            if (login->username[sizeof(login->username) - 1] ||
                login->password[sizeof(login->password) - 1] ||
                login->share[sizeof(login->share) - 1] || login->port == 0)
                return -EINVAL;
            int result = EeTcpConnect(login->server, login->port);
            if (result >= 0)
                result = smbProtocolLogin(login->username, login->password, login->share, SmbInitHashPassword);
            memset(login, 0, sizeof(*login));
            if (result < 0)
                EeTcpClose();
            return result;
        }
        case EE_SMB_OPEN: {
            if (request.input.path[sizeof(request.input.path) - 1] != '\0')
                return -EINVAL;
            u16 fid;
            int result = smbProtocolOpen(request.input.path, (u8 *)&fid, 0);
            return result < 0 ? result : fid;
        }
        case EE_SMB_CLOSE:
            return smbProtocolClose(request.fid);
        case EE_SMB_DISCONNECT:
            return EeTcpClose();
        case EE_SMB_READ_DISC: {
            unsigned int length = request.length;
            if (length == 0 || length > SMB_LARGE_READ_BYTES || length % EE_SMB_SECTOR_BYTES != 0 ||
                !EeTcpValidIopBuffer(request.destination, length))
                return -EINVAL;

            uint64_t offset = ((uint64_t)request.offset_high << 32) | request.offset_low;
            for (unsigned int done = 0; done < length;) {
                unsigned int chunk = length - done;
                unsigned int limit = smbProtocolReadSize(1);
                if (chunk > limit)
                    chunk = limit;
                void *destination = (void *)(uintptr_t)(request.destination + done);
                int result = smbProtocolRead(request.fid, offset, offset >> 32, destination, chunk, receiveDisc);
                if ((result == -EMSGSIZE || (result >= 0 && result % EE_SMB_SECTOR_BYTES != 0)) &&
                    chunk > SMB_SMALL_READ_BYTES) {
                    smbProtocolDisableLargeReads();
                    continue;
                }
                if (result <= 0 || result % EE_SMB_SECTOR_BYTES != 0)
                    return result < 0 ? result : -EIO;
                done += result;
                offset += result;
            }
            return length;
        }
    }
    return -EINVAL;
}

bool EeSmbPending(void)
{
    const volatile EeSmbRequest *published = UNCACHED_SEG(&request);
    return active || (published->sequence != 0 && published->sequence != sequence);
}

void EeSmbService(void)
{
    InvalidDCache(&request, (uint8_t *)&request + sizeof(request));
    sequence = request.sequence;
    if (!EeTcpValidIopBuffer(request.completion, sizeof(completion)))
        return;
    active = true;
    completion.result = runRequest();
    completion.sequence = sequence;
    EeTcpDmaToIop(&completion, request.completion, sizeof(completion));
    active = false;
}

uint32_t EeSmbStart(void)
{
    active = false;
    sequence = 0;
    memset(&request, 0, sizeof(request));
    SifWriteBackDCache(&request, sizeof(request));
    return (uint32_t)(uintptr_t)&request;
}
