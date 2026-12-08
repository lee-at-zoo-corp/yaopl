/*
  Copyright 2009, jimmikaelkael
  Licenced under Academic Free License version 3.0
  Review OpenUsbLd README & LICENSE files for further details.
   */

#include <stdio.h>
#include <errno.h>
#include <sysclib.h>
#include "smstcpip.h"
#include <limits.h>
#include <thbase.h>
#include <thsemap.h>
#include <intrman.h>
#include <sifman.h>

#include "oplsmb.h"
#include "smb.h"
#include "cdvd_config.h"
#include "ee_smb_client.h"

#include "smsutils.h"

#include "smb_protocol.h"

#define CLIENT_MAX_XMIT_SIZE   USHRT_MAX //Allow up to 65535 bytes to be transmitted.
// Match the menu SMB client's receive timeout when a server goes silent.
#define SMB_RECEIVE_IDLE_TIMEOUT_US (10 * 1000 * 1000)
#define SMB_RECEIVE_POLL_US         2000

int smb_io_sema = -1;

#define WAITIOSEMA(x)   WaitSema(x)
#define SIGNALIOSEMA(x) SignalSema(x)

// !!! ps2ip exports functions pointers !!!
extern int (*plwip_close)(int s);                                                                                                                 // #6
extern int (*plwip_connect)(int s, struct sockaddr *name, socklen_t namelen);                                                                     // #7
extern int (*plwip_recv)(int s, void *mem, int len, unsigned int flags);                                                                          // #9
extern int (*plwip_send)(int s, void *dataptr, int size, unsigned int flags);                                                                     // #11
extern int (*plwip_socket)(int domain, int type, int protocol);                                                                                   // #13
extern int (*plwip_setsockopt)(int s, int level, int optname, const void *optval, socklen_t optlen);                                              // #19
extern u32 (*pinet_addr)(const char *cp);                                                                                                         // #24
extern int (*plwip_socket_ready)(int s, int writing);

extern struct cdvdman_settings_smb cdvdman_settings;

static int main_socket = -1;

static int OpenTCPSession(struct in_addr dst_IP, u16 dst_port)
{
    register int sock, ret;
    int opt;
    struct sockaddr_in sock_addr;

    // Creating socket
    sock = plwip_socket(PF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0)
        return -2;

    opt = 1;
    plwip_setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (char *)&opt, sizeof(opt));

    memset(&sock_addr, 0, sizeof(sock_addr));
    sock_addr.sin_addr = dst_IP;
    sock_addr.sin_family = AF_INET;
    sock_addr.sin_port = htons(dst_port);

    ret = plwip_connect(sock, (struct sockaddr *)&sock_addr, sizeof(sock_addr));
    if (ret < 0) {
        plwip_close(sock);
        return ret;
    }

    return sock;
}

//-------------------------------------------------------------------------
int smbTransportSend(const void *buffer, int size)
{
    int remaining, result;
    const char *ptr = buffer;
    remaining = size;
    while (remaining > 0) {
        result = plwip_send(main_socket, (void *)ptr, remaining, 0);
        if (result <= 0)
            return result;

        ptr += result;
        remaining -= result;
    }

    return size;
}

int smbTransportReceive(void *buffer, int size)
{
    int remaining, result;
    char *ptr;

    ptr = buffer;
    remaining = size;
    while (remaining > 0) {
        unsigned int idle_us = 0;
        int ready;
        while ((ready = plwip_socket_ready(main_socket, 0)) == 0) {
            if (idle_us >= SMB_RECEIVE_IDLE_TIMEOUT_US)
                return -ETIMEDOUT;
            DelayThread(SMB_RECEIVE_POLL_US);
            idle_us += SMB_RECEIVE_POLL_US;
        }
        if (ready < 0)
            return ready;
        result = plwip_recv(main_socket, ptr, remaining, MSG_DONTWAIT);
        if (result <= 0)
            return result;

        ptr += result;
        remaining -= result;
    }

    return size;
}

int smbInitSemaphore(void)
{
    if (smb_io_sema < 0) {
        iop_sema_t semaphore = {.initial = 1, .max = 1, .attr = 1};
        smb_io_sema = CreateSema(&semaphore);
    }
    return smb_io_sema;
}

int smbLogin(const char *ip, int port, const char *username, const char *password, const char *share, OplSmbPwHashFunc_t hash_password)
{
    struct in_addr address = {.s_addr = pinet_addr(ip)};
    main_socket = OpenTCPSession(address, port);
    if (main_socket < 0)
        return main_socket;
    int result = smbProtocolLogin(username, password, share, hash_password);
    if (result < 0)
        smb_Disconnect();
    return result;
}

int smb_OpenAndX(char *filename, u8 *fid, int write)
{
    WAITIOSEMA(smb_io_sema);
    int result = smbEeEnabled() ? smbEeOpen(filename, fid, write) : smbProtocolOpen(filename, fid, write);
    SIGNALIOSEMA(smb_io_sema);
    return result;
}

int smb_Close(int fid)
{
    return smbEeEnabled() ? smbEeClose(fid) : smbProtocolClose(fid);
}

static int smb_read_file(u16 FID, u32 offsetlow, u32 offsethigh, void *readbuf, int nbytes, int disc_read)
{
    int result, remaining, toRead;
    char *ptr;

    remaining = nbytes;
    ptr = readbuf;

    WAITIOSEMA(smb_io_sema);

    int read_size = smbProtocolReadSize(disc_read && (cdvdman_settings.common.flags & IOPCORE_SMB_TAILSCALE));

    while (remaining > 0) {
        toRead = remaining > read_size ? read_size : remaining;

        result = smbProtocolRead(FID, offsetlow, offsethigh, ptr, toRead, NULL);
        if (result == -EMSGSIZE && toRead > SMB_SMALL_READ_BYTES) {
            smbProtocolDisableLargeReads();
            read_size = SMB_SMALL_READ_BYTES;
            continue;
        }
        if (result <= 0) {
            SIGNALIOSEMA(smb_io_sema);
            return result;
        }

        //Check for and handle overflow.
        if (offsetlow + result < offsetlow)
            offsethigh++;
        offsetlow += result;
        ptr += result;
        remaining -= result;
    }

    SIGNALIOSEMA(smb_io_sema);

    return nbytes;
}

int smb_ReadFile(u16 FID, u32 offsetlow, u32 offsethigh, void *readbuf, int nbytes)
{
    return smb_read_file(FID, offsetlow, offsethigh, readbuf, nbytes, 0);
}

//-------------------------------------------------------------------------
int smb_WriteFile(u16 FID, u32 offsetlow, u32 offsethigh, void *writebuf, int nbytes)
{
    int result, remaining, toWrite;
    char *ptr;

    remaining = nbytes;
    ptr = writebuf;

    WAITIOSEMA(smb_io_sema);

    while (remaining > 0) {
        toWrite = remaining > CLIENT_MAX_XMIT_SIZE ? CLIENT_MAX_XMIT_SIZE : remaining;

        result = smbProtocolWrite(FID, offsetlow, offsethigh, ptr, toWrite);
        if (result <= 0) {
            SIGNALIOSEMA(smb_io_sema);
            return result;
        }

        //Check for and handle overflow.
        if (offsetlow + result < offsetlow)
            offsethigh++;
        offsetlow += result;
        ptr += result;
        remaining -= result;
    }

    SIGNALIOSEMA(smb_io_sema);

    return nbytes;
}

//-------------------------------------------------------------------------
int smb_ReadCD(unsigned int lsn, unsigned int nsectors, void *buf, int part_num)
{
    if (smbEeEnabled()) {
        WAITIOSEMA(smb_io_sema);
        int result = smbEeRead(cdvdman_settings.FIDs[part_num], lsn, nsectors, buf);
        SIGNALIOSEMA(smb_io_sema);
        return result;
    }
    return smb_read_file(cdvdman_settings.FIDs[part_num], lsn * 2048, lsn >> 21, buf, (int)(nsectors * 2048), 1);
}

void smb_CloseAll(void)
{
    int i, fd;

    for (i = 0; i < cdvdman_settings.common.NumParts; i++) {
        fd = cdvdman_settings.FIDs[i];
        if (fd >= 0) {
            smb_Close(fd);
            cdvdman_settings.FIDs[i] = -1;
        }
    }
}

//-------------------------------------------------------------------------
int smb_Disconnect(void)
{
    if (smbEeEnabled())
        return smbEeDisconnect();
    if (main_socket >= 0) {
        plwip_close(main_socket);
        main_socket = -1;
    }

    return 1;
}
