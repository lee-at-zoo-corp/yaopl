/*
  Copyright 2009-2010, jimmikaelkael
  Licenced under Academic Free License version 3.0
  Review Open PS2 Loader README & LICENSE files for further details.
*/

#include "smstcpip.h"
#include "internal.h"

#include "device.h"
#include "ee_smb_client.h"
#include "../../network/smbinit/smbauth.h"

extern struct cdvdman_settings_smb cdvdman_settings;

extern struct irx_export_table _exp_oplsmb;

extern int smb_io_sema;

static void ps2ip_init(void);

// !!! ps2ip exports functions pointers !!!
int (*plwip_close)(int s);                                                                                                                 // #6
int (*plwip_connect)(int s, struct sockaddr *name, socklen_t namelen);                                                                     // #7
int (*plwip_recv)(int s, void *mem, int len, unsigned int flags);                                                                          // #9
int (*plwip_send)(int s, void *dataptr, int size, unsigned int flags);                                                                     // #11
int (*plwip_socket)(int domain, int type, int protocol);                                                                                   // #13
int (*plwip_setsockopt)(int s, int level, int optname, const void *optval, socklen_t optlen);                                              // #19
u32 (*pinet_addr)(const char *cp);                                                                                                         // #24
int (*plwip_socket_ready)(int s, int writing);

#define PS2IP_SOCKET_READY_EXPORT 42

#define SMB_SECTOR_SIZE 2048
#define SMB_READ_AHEAD_MAX_SECTORS 32

static struct
{
    u8 *data;
    u32 lsn;
    u64 next_lsn;
    unsigned int capacity;
    unsigned int pending;
    unsigned int valid;
    int lock;
    int wake;
    int stopped;
} read_ahead = {.next_lsn = (u64)-1};

static void read_ahead_thread(void *arg)
{
    while (1) {
        WaitSema(read_ahead.wake);
        WaitSema(read_ahead.lock);
        if (read_ahead.pending && !read_ahead.stopped) {
            if (DeviceReadSectors(read_ahead.lsn, read_ahead.data, read_ahead.pending) == SCECdErNO)
                read_ahead.valid = read_ahead.pending;
            read_ahead.pending = 0;
        }
        SignalSema(read_ahead.lock);
    }
}

int smb_init_read_ahead(void)
{
    unsigned int capacity = cdvdman_settings.common.zso_cache;
    if (!(cdvdman_settings.common.flags & IOPCORE_SMB_TAILSCALE) ||
        cdvdman_settings.common.NumParts != 1 || !cdvdman_settings.common.mediaLsnCount ||
        !capacity)
        return 0;

    if (capacity > SMB_READ_AHEAD_MAX_SECTORS)
        capacity = SMB_READ_AHEAD_MAX_SECTORS;
    read_ahead.capacity = capacity;
    read_ahead.data = AllocSysMemory(ALLOC_FIRST, capacity * SMB_SECTOR_SIZE, NULL);
    if (read_ahead.data == NULL)
        return 0;

    iop_sema_t sema = {.initial = 1, .max = 1};
    read_ahead.lock = CreateSema(&sema);
    sema.initial = 0;
    read_ahead.wake = CreateSema(&sema);
    if (read_ahead.lock >= 0 && read_ahead.wake >= 0) {
        // Schedule speculative reads below the CD read thread (priority 0x0f).
        iop_thread_t thread = {.attr = TH_C, .thread = read_ahead_thread, .priority = 0x20, .stacksize = 0x1000};
        int id = CreateThread(&thread);
        if (id >= 0) {
            if (StartThread(id, NULL) == 0)
                return 1;
            DeleteThread(id);
        }
    }
    if (read_ahead.wake >= 0)
        DeleteSema(read_ahead.wake);
    if (read_ahead.lock >= 0)
        DeleteSema(read_ahead.lock);
    FreeSysMemory(read_ahead.data);
    read_ahead.data = NULL;
    return 0;
}

static void stop_read_ahead(void)
{
    if (read_ahead.data == NULL)
        return;

    // Drain an active read before closing the ISO or locking the SMB socket.
    WaitSema(read_ahead.lock);
    read_ahead.stopped = 1;
    read_ahead.pending = 0;
    SignalSema(read_ahead.lock);
}

int smb_read_sectors_ahead(u64 lsn, void *buffer, unsigned int sectors)
{
    WaitSema(read_ahead.lock);
    if (read_ahead.stopped) {
        SignalSema(read_ahead.lock);
        return SCECdErREAD;
    }

    // A foreground read can cancel a speculative read that has yet to start.
    read_ahead.pending = 0;
    u64 next_lsn = lsn + sectors;
    int sequential = lsn == read_ahead.next_lsn;
    u8 *destination = buffer;
    if (lsn >= read_ahead.lsn && lsn - read_ahead.lsn < read_ahead.valid) {
        unsigned int offset = lsn - read_ahead.lsn;
        unsigned int cached = read_ahead.valid - offset;
        if (cached > sectors)
            cached = sectors;
        memcpy(destination, read_ahead.data + offset * SMB_SECTOR_SIZE, cached * SMB_SECTOR_SIZE);
        destination += cached * SMB_SECTOR_SIZE;
        lsn += cached;
        sectors -= cached;
        if (offset + cached == read_ahead.valid)
            read_ahead.valid = 0;
    } else {
        read_ahead.valid = 0;
    }

    int result = sectors ? DeviceReadSectors(lsn, destination, sectors) : SCECdErNO;
    read_ahead.next_lsn = result == SCECdErNO ? next_lsn : (u64)-1;
    if (result == SCECdErNO && sequential && read_ahead.valid == 0 && next_lsn < cdvdman_settings.common.mediaLsnCount) {
        unsigned int remaining = cdvdman_settings.common.mediaLsnCount - next_lsn;
        read_ahead.lsn = next_lsn;
        read_ahead.pending = remaining < read_ahead.capacity ? remaining : read_ahead.capacity;
        SignalSema(read_ahead.wake);
    }
    SignalSema(read_ahead.lock);
    return result;
}

static void ps2ip_init(void)
{
    modinfo_t info;
    getModInfo("ps2ip\0\0\0", &info);

    // Set functions pointers here
    plwip_close = info.exports[6];
    plwip_connect = info.exports[7];
    plwip_recv = info.exports[9];
    plwip_send = info.exports[11];
    plwip_socket = info.exports[13];
    plwip_setsockopt = info.exports[19];
    pinet_addr = info.exports[24];
    plwip_socket_ready = info.exports[PS2IP_SOCKET_READY_EXPORT];
}

int smb_ConfigureEeLan(u32 ring)
{
    modinfo_t info;
    if (!getModInfo("ps2ip\0\0\0", &info) || info.version != OPL_EE_LAN_PS2IP_VERSION)
        return -1;
    int (*set_ring)(u32) = info.exports[EE_TCP_LAN_EXPORT];
    return set_ring(ring);
}

int smb_NegotiateProt(void)
{
    int result = smbInitSemaphore();
    if (result < 0)
        return result;

    char share[EE_SMB_PATH_BYTES];
    sprintf(share, "\\\\%s\\%s", cdvdman_settings.smb_ip, cdvdman_settings.smb_share);
    ps2ip_init();
    if (smbEeEnabled())
        return smbEeLogin(pinet_addr(cdvdman_settings.smb_ip), cdvdman_settings.smb_port,
                          cdvdman_settings.smb_user, cdvdman_settings.smb_password, share);
    return smbLogin(cdvdman_settings.smb_ip, cdvdman_settings.smb_port,
                    cdvdman_settings.smb_user, cdvdman_settings.smb_password, share, SmbInitHashPassword);
}

void DeviceInit(void)
{
    RegisterLibraryEntries(&_exp_oplsmb);
}

void DeviceDeinit(void)
{
    // The IOP runs this callback during reboot with interrupts disabled.
    // EE sessions are read-only and the reset has already stopped their mailbox.
    if (!smbEeEnabled())
        DeviceUnmount();
}

int DeviceReady(void)
{
    return SCECdComplete;
}

void DeviceFSInit(void)
{
    int i = 0;
    char tmp_str[256];

    if (!(cdvdman_settings.common.flags & IOPCORE_SMB_FORMAT_USBLD)) {
        if (cdvdman_settings.smb_prefix[0]) {
            sprintf(tmp_str, "\\%s\\%s\\%s", cdvdman_settings.smb_prefix, cdvdman_settings.common.media == 0x12 ? "CD" : "DVD", cdvdman_settings.filename);
        } else {
            sprintf(tmp_str, "\\%s\\%s", cdvdman_settings.common.media == 0x12 ? "CD" : "DVD", cdvdman_settings.filename);
        }

        smb_OpenAndX(tmp_str, (u8 *)&cdvdman_settings.FIDs[i++], 0);
    } else {
        // Open all parts files
        for (i = 0; i < cdvdman_settings.common.NumParts; i++) {
            if (cdvdman_settings.smb_prefix[0])
                sprintf(tmp_str, "\\%s\\%s.%02x", cdvdman_settings.smb_prefix, cdvdman_settings.filename, i);
            else
                sprintf(tmp_str, "\\%s.%02x", cdvdman_settings.filename, i);

            smb_OpenAndX(tmp_str, (u8 *)&cdvdman_settings.FIDs[i], 0);
        }
    }
}

void DeviceLock(void)
{
    stop_read_ahead();
    WaitSema(smb_io_sema);
}

void DeviceUnmount(void)
{
    stop_read_ahead();
    smb_CloseAll();
    smb_Disconnect();
}

void DeviceStop(void)
{
}

int DeviceReadSectors(u64 lsn, void *buffer, unsigned int sectors)
{
    register u32 r, sectors_to_read, lbound, ubound, nlsn, offslsn;
    register int i, esc_flag = 0;
    u8 *p = (u8 *)buffer;
    int rv = SCECdErNO;

    lbound = 0;
    ubound = (cdvdman_settings.common.NumParts > 1) ? 0x80000 : 0xFFFFFFFF;
    offslsn = (u32)lsn;
    r = nlsn = 0;
    sectors_to_read = sectors;

    for (i = 0; i < cdvdman_settings.common.NumParts; i++, lbound = ubound, ubound += 0x80000, offslsn -= 0x80000) {

        if ((u32)lsn >= lbound && (u32)lsn < ubound) {
            if (((u32)lsn + sectors) > (ubound - 1)) {
                sectors_to_read = ubound - (u32)lsn;
                sectors -= sectors_to_read;
                nlsn = ubound;
            } else
                esc_flag = 1;

            if (smb_ReadCD(offslsn, sectors_to_read, &p[r], i) <= 0) {
                rv = SCECdErREAD;
                break;
            }

            r += sectors_to_read * 2048;
            offslsn += sectors_to_read;
            sectors_to_read = sectors;
            lsn = nlsn;
        }

        if (esc_flag)
            break;
    }

    return rv;
}
