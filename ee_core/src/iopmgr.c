/*
  Copyright 2009-2010, Ifcaro, jimmikaelkael & Polo
  Copyright 2006-2008 Polo
  Licenced under Academic Free License version 3.0
  Review OpenUsbLd README & LICENSE files for further details.

  Some parts of the code are taken from HD Project by Polo
*/

#include <iopcontrol.h>
#include <timer.h>

#include "ee_core.h"
#include "iopmgr.h"
#include "modules.h"
#include "modmgr.h"
#include "util.h"
#include "syshook.h"
#include "coreconfig.h"
#include "../../include/sif_dma.h"

extern int _iop_reboot_count;
static int imgdrv_offset_ioprpimg = 0;
static int imgdrv_offset_ioprpsiz = 0;

// cpu_ticks() reads COP0 Count, which advances once per EE CPU cycle.
#define EE_COUNT_TICKS_PER_SECOND (2u * kBUSCLK)
#define TAILSCALE_RPC_BIND_TIMEOUT_SECONDS 1u
#define TAILSCALE_DIRECT_TIMEOUT_SECONDS  24u

static int startTailscale(const TailscalePeer *peer, u64 handoff_clock)
{
    static SifRpcClientData_t client __attribute__((aligned(64)));
    static TailscalePeer input __attribute__((aligned(64)));
    static s32 result __attribute__((aligned(64)));
    memset(&client, 0, sizeof(client));
    input = *peer;
    u64 now = GetTimerSystemTime();
    if (now > handoff_clock)
        input.unix_time += (now - handoff_clock) / kBUSCLK;
    // A game can reset the IOP more than once while keeping the same EE config.
    static u32 reset_serial;
    reset_serial++;
    for (unsigned int i = 0; i < sizeof(reset_serial); i++)
        input.random_seed[i] ^= reset_serial >> (i * 8);

    if (LoadOPLModule(OPL_MODULE_ID_TAILSCALE, 0, 0, NULL) < 0)
        return 0;
    u32 start = cpu_ticks();
    do {
        if (SifBindRpc(&client, TAILSCALE_RPC_ID, 0) >= 0 && client.server != NULL)
            break;
        nopdelay();
    } while ((u32)(cpu_ticks() - start) < EE_COUNT_TICKS_PER_SECOND * TAILSCALE_RPC_BIND_TIMEOUT_SECONDS);
    if (client.server == NULL ||
        SifCallRpc(&client, TAILSCALE_RPC_START, 0, &input, sizeof(input), &result, sizeof(result), NULL, NULL) < 0 ||
        result != 0) {
        memset(&input, 0, sizeof(input));
        return 0;
    }
    memset(&input, 0, sizeof(input));

    u32 previous = cpu_ticks();
    u64 elapsed_ticks = 0;
    bool has_relay = peer->relays[0].port != 0 || peer->relays[1].port != 0;
    unsigned int timeout_seconds = has_relay ? TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS : TAILSCALE_DIRECT_TIMEOUT_SECONDS;
    const u64 tunnel_timeout_ticks = (u64)EE_COUNT_TICKS_PER_SECOND * timeout_seconds;
    do {
        if (SifCallRpc(&client, TAILSCALE_RPC_STATUS, 0, NULL, 0, &result, sizeof(result), NULL, NULL) < 0)
            return 0;
        if (result > 0)
            return 1;
        nopdelay();

        // Count wraps about every 14.6 seconds. Each poll adds a wrap-safe delta.
        u32 current = cpu_ticks();
        elapsed_ticks += (u32)(current - previous);
        previous = current;
    } while (elapsed_ticks < tunnel_timeout_ticks);
    return 0;
}

static void ResetIopSpecial(const char *args, unsigned int arglen)
{
    USE_LOCAL_EECORE_CONFIG;
    int i;
    void *pIOP_buffer, *IOPRP_img, *imgdrv_irx;
    unsigned int length_rounded, CommandLen, size_IOPRP_img, size_imgdrv_irx;
    char command[RESET_ARG_MAX + 1];

    if (arglen > 0) {
        strncpy(command, args, arglen);
        command[arglen] = '\0'; /* In a normal IOP reset process, the IOP reset command line will be NULL-terminated properly somewhere.
                        Since we're now taking things into our own hands, NULL terminate it here.
                        Some games like SOCOM3 will use a command line that isn't NULL terminated, resulting in things like "cdrom0:\RUN\IRX\DNAS300.IMGG;1" */
        _strcpy(&command[arglen + 1], "host0:");
        CommandLen = arglen + 7;
    } else {
        _strcpy(command, "host0:");
        CommandLen = 6;
    }

    GetOPLModInfo(OPL_MODULE_ID_IOPRP, &IOPRP_img, &size_IOPRP_img);
    GetOPLModInfo(OPL_MODULE_ID_IMGDRV, &imgdrv_irx, &size_imgdrv_irx);

    length_rounded = SIF_DMA_ROUND_UP(size_IOPRP_img);
    pIOP_buffer = SifAllocIopHeap(length_rounded);

    CopyToIop(IOPRP_img, length_rounded, pIOP_buffer);

    if (imgdrv_offset_ioprpimg == 0 || imgdrv_offset_ioprpsiz == 0) {
        for (i = 0; i < size_imgdrv_irx; i += 4) {
            if (*(u32 *)((&((unsigned char *)imgdrv_irx)[i])) == 0xDEC1DEC1) {
                imgdrv_offset_ioprpimg = i;
            }
            if (*(u32 *)((&((unsigned char *)imgdrv_irx)[i])) == 0xDEC2DEC2) {
                imgdrv_offset_ioprpsiz = i;
            }
        }
    }

    *(void **)(UNCACHED_SEG(&((unsigned char *)imgdrv_irx)[imgdrv_offset_ioprpimg])) = pIOP_buffer;
    *(u32 *)(UNCACHED_SEG(&((unsigned char *)imgdrv_irx)[imgdrv_offset_ioprpsiz])) = size_IOPRP_img;

    LoadMemModule(0, imgdrv_irx, size_imgdrv_irx, 0, NULL);

    DIntr();
    ee_kmode_enter();
    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_BOOTEND);
    ee_kmode_exit();
    EIntr();

    LoadOPLModule(OPL_MODULE_ID_UDNL, SIF_RPC_M_NOWAIT, CommandLen, command);

    DIntr();
    ee_kmode_enter();
    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_SIFINIT);
    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_CMDINIT);
    Old_SifSetReg(SIF_SYSREG_RPCINIT, 0);
    Old_SifSetReg(SIF_SYSREG_SUBADDR, (int)NULL);
    ee_kmode_exit();
    EIntr();

    LoadFileExit(); // OPL's integrated LOADFILE RPC does not automatically unbind itself after IOP resets.

    _iop_reboot_count++; // increment reboot counter to allow RPC clients to detect unbinding!

    while (!SifIopSync()) {
        ;
    }

    SifInitRpc(0);
    SifInitIopHeap();
    LoadFileInit();
    sbv_patch_enable_lmb();

    DPRINTF("Loading extra IOP modules...\n");
    void *unpack;
    unsigned int unpack_size;
    if (GetOPLModInfo(OPL_MODULE_ID_UNPACK, &unpack, &unpack_size) == 0)
        LoadMemModule(0, unpack, unpack_size, 0, NULL);


#ifdef __LOAD_DEBUG_MODULES
#if !defined(TTY_PPC)
    LoadOPLModule(OPL_MODULE_ID_SMSTCPIP, 0, 0, NULL);
    LoadOPLModule(OPL_MODULE_ID_SMAP, 0, g_ipconfig_len, g_ipconfig);
#endif
#ifdef __DECI2_DEBUG
    LoadOPLModule(OPL_MODULE_ID_DRVTIF, 0, 0, NULL);
    LoadOPLModule(OPL_MODULE_ID_TIFINET, 0, 0, NULL);
#elif defined(TTY_UDP)
    LoadOPLModule(OPL_MODULE_ID_UDPTTY, 0, 0, NULL);
    LoadOPLModule(OPL_MODULE_ID_IOPTRAP, 0, 0, NULL);
#elif defined(TTY_PPC)
    LoadOPLModule(OPL_MODULE_ID_PPCTTY, 0, 0, NULL);
    LoadOPLModule(OPL_MODULE_ID_IOPTRAP, 0, 0, NULL);
#endif
#endif

#ifdef PADEMU
#define PADEMU_ARG || config->EnablePadEmuOp
#else
#define PADEMU_ARG
#endif
    if (config->GameMode == BDM_USB_MODE PADEMU_ARG) {
        LoadOPLModule(OPL_MODULE_ID_USBD, 0, 11, "thpri=2,3");
    }

    LoadOPLModule(OPL_MODULE_ID_SIO2MAN, 0, 0, NULL);

    switch (config->GameMode) {
        case BDM_USB_MODE:
            LoadOPLModule(OPL_MODULE_ID_USBMASSBD, 0, 0, NULL);
            break;
        case ETH_MODE:
#ifndef __LOAD_DEBUG_MODULES
            LoadOPLModule(OPL_MODULE_ID_SMSTCPIP, 0, 0, NULL);
            LoadOPLModule(OPL_MODULE_ID_SMAP, 0, g_ipconfig_len, g_ipconfig);
#endif
            if (!config->useTailscale || startTailscale(&config->tailscalePeer, config->tailscaleClock))
                LoadOPLModule(OPL_MODULE_ID_SMBINIT, 0, 0, NULL);
            break;
        case HDD_MODE:
            break;
        case BDM_ILK_MODE:
            LoadOPLModule(OPL_MODULE_ID_ILINK, 0, 0, NULL);
            LoadOPLModule(OPL_MODULE_ID_ILINKBD, 0, 0, NULL);
            break;
        case BDM_M4S_MODE:
            LoadOPLModule(OPL_MODULE_ID_MX4SIOBD, 0, 0, NULL);
            break;
        case BDM_HDD_MODE:
            break;
        case MMCE_MODE:
            // The card keeps the ISO open across the reset; the driver only needs the SDK sio2man loaded above.
            LoadOPLModule(OPL_MODULE_ID_MMCEDRV, 0, 0, NULL);
            break;
        case BDM_UDP_MODE: {
            // dev9 and bdm come from cdvdman; the server is found by broadcast, so only the PS2's IP is passed.
            char ip_arg[3 + sizeof(config->g_ps2_ip)];
            _strcpy(ip_arg, "ip=");
            _strcpy(&ip_arg[3], config->g_ps2_ip);
            LoadOPLModule(OPL_MODULE_ID_UDPBD_SMAP, 0, 0, NULL);
            LoadOPLModule(OPL_MODULE_ID_UDPBD_MINISTACK, 0, strlen(ip_arg) + 1, ip_arg);
            LoadOPLModule(OPL_MODULE_ID_UDPBD, 0, 0, NULL);
            break;
        }
    };
}

/*----------------------------------------------------------------*/
/* Reset IOP to include our modules.                              */
/*----------------------------------------------------------------*/
int New_Reset_Iop(const char *arg, int arglen)
{
    USE_LOCAL_EECORE_CONFIG;
    DPRINTF("New_Reset_Iop start!\n");
    if (EnableDebug)
        DBGCOL(0xFF00FF, IOPMGR, "New_Reset_Iop()");

    SifInitRpc(0);

    iop_reboot_count++;

    // Reseting IOP.
    while (!Reset_Iop("", 0)) {
        ;
    }
    while (!SifIopSync()) {
        ;
    }

    SifInitRpc(0);
    SifInitIopHeap();
    LoadFileInit();
    sbv_patch_enable_lmb();

    ResetIopSpecial(NULL, 0);
    if (EnableDebug)
        DBGCOL(0x00A5FF, IOPMGR, "ResetIopSpecial (without args) finished!");

    if (arglen > 0) {
        ResetIopSpecial(&arg[10], arglen - 10);
        if (EnableDebug)
            DBGCOL(0x00FFFF, IOPMGR, "ResetIopSpecial (with args) finished!");
    }

    if (iop_reboot_count >= 2) {
#ifdef PADEMU
        config->PadEmuSettings |= (LoadOPLModule(OPL_MODULE_ID_MCEMU, 0, 0, NULL) > 0) << 24;
#else
        LoadOPLModule(OPL_MODULE_ID_MCEMU, 0, 0, NULL);
#endif
    }

#ifdef PADEMU
    if (iop_reboot_count >= 2 && config->EnablePadEmuOp) {
        char args_for_pademu[8];
        memcpy(args_for_pademu, &config->PadEmuSettings, 4);
        memcpy(args_for_pademu + 4, &config->PadMacroSettings, 4);
        LoadOPLModule(OPL_MODULE_ID_PADEMU, 0, sizeof(args_for_pademu), args_for_pademu);
    }
#endif

    DPRINTF("Exiting services...\n");
    SifExitIopHeap();
    LoadFileExit();
    SifExitRpc();

    DPRINTF("New_Reset_Iop complete!\n");
    // we have 4 SifSetReg calls to skip in ELF's SifResetIop, not when we use it ourselves
    if (set_reg_disabled)
        set_reg_hook = 4;

    if (EnableDebug)
        BGCOLND(0x000000);

    return 1;
}

/*----------------------------------------------------------------------------------------*/
/* Reset IOP. This function replaces SifIopReset from the PS2SDK                          */
/*----------------------------------------------------------------------------------------*/
int Reset_Iop(const char *arg, int mode)
{
    static SifCmdResetData_t reset_pkt __attribute__((aligned(64)));
    struct t_SifDmaTransfer dmat;
    int arglen;

    _iop_reboot_count++; // increment reboot counter to allow RPC clients to detect unbinding!

    /*    SifStopDma();        For the sake of IGR (Which uses this function), don't disable SIF0 (IOP -> EE)
                because some games will be still spamming DMA transfers across SIF0 when IGR is invoked.
                SCE documents that DMA transfers should be stopped before IOP resets, but has neglected
                to explain the effects of not doing so.
                So far, it seems like the SIF (at least SIF0) will stop functioning properly.

                2 commits before this one, OPL appears to have worked around this problem by preventing
                the SIF BOOTEND flag from being set,
                which allowed SifInitCmd() to run ASAP (Even before the IOP finishes rebooting.
                That caused SifSetDChain() to be run ASAP, which re-enables SIF0.
                I don't find that a good workaround because it may result in a timing problem.    */

    for (arglen = 0; arg[arglen] != '\0'; arglen++)
        reset_pkt.arg[arglen] = arg[arglen];

    reset_pkt.header.psize = sizeof reset_pkt; // dsize is not initialized (and not processed, even on the IOP).
    reset_pkt.header.cid = SIF_CMD_RESET_CMD;
    reset_pkt.arglen = arglen;
    reset_pkt.mode = mode;

    dmat.src = &reset_pkt;
    dmat.dest = (void *)SifGetReg(SIF_SYSREG_SUBADDR);
    dmat.size = sizeof(reset_pkt);
    dmat.attr = SIF_DMA_ERT | SIF_DMA_INT_O;
    SifWriteBackDCache(&reset_pkt, sizeof(reset_pkt));

    DIntr();
    ee_kmode_enter();
    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_BOOTEND);

    if (!Old_SifSetDma(&dmat, 1)) {
        ee_kmode_exit();
        EIntr();
        return 0;
    }

    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_SIFINIT);
    Old_SifSetReg(SIF_REG_SMFLAG, SIF_STAT_CMDINIT);
    Old_SifSetReg(SIF_SYSREG_RPCINIT, 0);
    Old_SifSetReg(SIF_SYSREG_SUBADDR, (int)NULL);
    ee_kmode_exit();
    EIntr();

    return 1;
}
