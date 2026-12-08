/*
  Copyright 2009-2010, Ifcaro, jimmikaelkael & Polo
  Copyright 2006-2008 Polo
  Licenced under Academic Free License version 3.0
  Review OpenUsbLd README & LICENSE files for further details.

  Some parts of the code are taken from HD Project by Polo
*/

#include "ee_core.h"
#include "asm.h"
#include "iopmgr.h"
#include "modmgr.h"
#include "util.h"
#include "patches.h"
#include "padhook.h"
#include "syshook.h"
#include "coreconfig.h"
#ifdef EE_SMB
#include "ee_tcp.h"
int ee_smb_worker_pending;
#endif

#include <syscallnr.h>
#include <ee_regs.h>
#include <ps2_reg_defs.h>

int set_reg_hook;
int set_reg_disabled;
int iop_reboot_count = 0;

int padOpen_hooked = 0;
int disable_padOpen_hook = 1;

extern void *_end;

// Global data
u32 (*Old_SifSetDma)(SifDmaTransfer_t *sdd, s32 len);
int (*Old_SifSetReg)(u32 register_num, int register_value);
int (*Old_ExecPS2)(void *entry, void *gp, int num_args, char *args[]);
int (*Old_CreateThread)(ee_thread_t *thread_param);
void (*Old_Exit)(s32 exit_code);
void (*Old_SetOsdConfigParam)(ConfigParam *osdconfig);
void (*Old_GetOsdConfigParam)(ConfigParam *osdconfig);

/*----------------------------------------------------------------------------------------*/
/* This function is called when SifSetDma catches a reboot request.                       */
/*----------------------------------------------------------------------------------------*/
u32 New_SifSetDma(SifDmaTransfer_t *sdd, s32 len)
{
#ifdef EE_SMB
    ee_smb_worker_pending = 0;
#endif
    // Hook padOpen function to install In Game Reset
    if (!(g_compat_mask & COMPAT_MODE_6) && padOpen_hooked == 0) {
        Install_IGR();
        padOpen_hooked = Install_PadOpen_Hook(0x00100000, 0x01ff0000, PADOPEN_HOOK);
    }

    struct _iop_reset_pkt *reset_pkt = (struct _iop_reset_pkt *)sdd->src;

    disable_padOpen_hook = 1;

    // does IOP reset
    if (!New_Reset_Iop(reset_pkt->arg, reset_pkt->arglen)) {
        DPRINTF("Could not reconnect the game to SMB after IOP reset.\n");
        sysExit(1);
        return 0;
    }

    disable_padOpen_hook = 0;

    return 1;
}

#ifdef EE_SMB
static bool rpcNeedsDisc(const SifDmaTransfer_t *sdd, s32 len)
{
    const SifRpcCallPkt_t *rpc = sdd[len - 1].src;
    const u32 server = (u32)(uintptr_t)rpc->sd;
    // Read the server ID through the EE's uncached mapping of IOP RAM.
    if (server != 0 && server % sizeof(u32) == 0 && server <= EE_TCP_IOP_RAM_BYTES - sizeof(u32)) {
        const u32 iop_ram = 0xbc000000u;
        int interrupts_enabled = DIntr();
        ee_kmode_enter();
        const u32 service = *(volatile const u32 *)(iop_ram + server);
        ee_kmode_exit();
        if (interrupts_enabled)
            EIntr();

        const u32 cdvd_ncmd = 0x80000595u;
        const u32 cdvd_searchfile = 0x80000597u;
        if (service == cdvd_ncmd || service == cdvd_searchfile)
            return true;
    }

    if (len == 2 && sdd[0].src != NULL && sdd[0].size > 0) {
        // File I/O and LOADFILE also access discs, by a path in the RPC payload.
        const u8 *payload = sdd[0].src;
        const u32 limit = sdd[0].size < 32 ? sdd[0].size : 32;
        for (u32 i = 0; i + sizeof("cdrom") - 1 <= limit; i++) {
            if (_memcmp(payload + i, "cdrom", sizeof("cdrom") - 1) == 0 ||
                _memcmp(payload + i, "CDROM", sizeof("CDROM") - 1) == 0)
                return true;
        }
    }
    return false;
}

u32 StartEeSmbOnRpc(SifDmaTransfer_t *sdd, s32 len)
{
    if (ee_smb_worker_pending && rpcNeedsDisc(sdd, len)) {
        ee_smb_worker_pending = 0;
        if (!EeTcpStartWorker()) {
            sysExit(1);
            return 0;
        }
    }

    // Submit the original game RPC directly so it does not reenter this hook.
    int interrupts_enabled = DIntr();
    ee_kmode_enter();
    u32 dma = Old_SifSetDma(sdd, len);
    ee_kmode_exit();
    if (interrupts_enabled)
        EIntr();
    return dma;
}
#endif

// ------------------------------------------------------------------------
void sysLoadElf(char *filename, int argc, char **argv)
{
    USE_LOCAL_EECORE_CONFIG;
    int r;
    t_ExecData elf;

    SifInitRpc(0);

    DPRINTF("t_loadElf()\n");

    DPRINTF("t_loadElf: Resetting IOP...\n");

    set_reg_disabled = 0;
    if (!New_Reset_Iop(NULL, 0)) {
        DPRINTF("Could not mount the SMB share for the game loader.\n");
        sysExit(1);
        return;
    }
    set_reg_disabled = 1;

    iop_reboot_count = 1;

    SifInitRpc(0);
    LoadFileInit();

    DPRINTF("t_loadElf: elf path = '%s'\n", filename);

    if (EnableDebug)
        DBGCOL(0x00FF00, SYSHOOK, "WipeUserMemory()");

    DPRINTF("t_loadElf: cleaning user memory...");

    // wipe user memory
    WipeUserMemory((void *)&_end, (void *)config->ModStorageStart);
    // The upper half (from ModStorageEnd to GetMemorySize()) is taken care of by LoadExecPS2().
    // WipeUserMemory((void *)ModStorageEnd, (void *)GetMemorySize());

    FlushCache(0);

    DPRINTF(" done\n");

    DPRINTF("t_loadElf: loading elf...");
    r = LoadElf(filename, &elf);

    if (!r) {
        DPRINTF(" done\n");

        DPRINTF("t_loadElf: trying to apply patches...\n");
        // applying needed patches
        apply_patches(filename);

        DPRINTF("t_loadElf: exiting services...\n");
        // exit services
        FlushCache(0);
        FlushCache(2);
        SifExitIopHeap();
        LoadFileExit();
        SifExitRpc();

        disable_padOpen_hook = 0;

#ifdef EE_SMB
        // ExecPS2 clears the scheduler and interrupt handlers. If the game
        // keeps this IOP image, start the worker when it first accesses the disc.
        ee_smb_worker_pending = config->useEeSmb;
#endif
        DPRINTF("t_loadElf: executing...\n");
        CleanExecPS2((void *)elf.epc, (void *)elf.gp, argc, argv);
    }

    DPRINTF(" failed\n");

    // Error
    DBGCOL(0xFFFFFF, LOADELF, "sysLoadElf() error. hitting function end");
    SleepThread();
}

static void unpatchEELOADCopy(void)
{
    USE_LOCAL_EECORE_CONFIG;
    vu32 *p = (vu32 *)config->eeloadCopy;

    p[1] = 0x0240302D; /* daddu    a2, s2, zero */
    p[2] = 0x8FA50014; /* lw       a1, 0x0014(sp) */
    p[3] = 0x8C67000C; /* lw       a3, 0x000C(v1) */
}

static void unpatchInitUserMemory(void)
{
    USE_LOCAL_EECORE_CONFIG;
    vu16 *p = (vu16 *)config->initUserMemory;

    /*
     * Reset the start of user memory to 0x00082000, by changing the immediate value being loaded into $a0.
     *  lui  $a0, 0x0008
     *  jal  InitializeUserMemory
     *  ori  $a0, $a0, 0x2000
     */
    p[0] = 0x0008;
    p[4] = 0x2000;
}

void sysExit(s32 exit_code)
{
    Remove_Kernel_Hooks();
    IGR_Exit(exit_code);
}

void hook_SetOsdConfigParam(ConfigParam *osdconfig)
{
    USE_LOCAL_EECORE_CONFIG;

    DPRINTF("%s: called\n", __func__);
    config->CustomOSDConfigParam.spdifMode = osdconfig->spdifMode;
    config->CustomOSDConfigParam.screenType = osdconfig->screenType;
    config->CustomOSDConfigParam.videoOutput = osdconfig->videoOutput;
    config->CustomOSDConfigParam.japLanguage = osdconfig->japLanguage;
    config->CustomOSDConfigParam.ps1drvConfig = osdconfig->ps1drvConfig;
    config->CustomOSDConfigParam.version = osdconfig->version;
    config->CustomOSDConfigParam.language = osdconfig->language;
    config->CustomOSDConfigParam.timezoneOffset = osdconfig->timezoneOffset;
}

void hook_GetOsdConfigParam(ConfigParam *osdconfig)
{
    USE_LOCAL_EECORE_CONFIG;

    DPRINTF("%s: called\n", __func__);
    osdconfig->spdifMode = config->CustomOSDConfigParam.spdifMode;
    osdconfig->screenType = config->CustomOSDConfigParam.screenType;
    osdconfig->videoOutput = config->CustomOSDConfigParam.videoOutput;
    osdconfig->japLanguage = config->CustomOSDConfigParam.japLanguage;
    osdconfig->ps1drvConfig = config->CustomOSDConfigParam.ps1drvConfig;
    osdconfig->version = config->CustomOSDConfigParam.version;
    osdconfig->language = config->CustomOSDConfigParam.language;
    osdconfig->timezoneOffset = config->CustomOSDConfigParam.timezoneOffset;
}

/*----------------------------------------------------------------------------------------*/
/* Replace SifSetDma, SifSetReg, LoadExecPS2 syscalls in kernel. (Game Loader)            */
/* Replace CreateThread and ExecPS2 syscalls in kernel. (In Game Reset)                   */
/*----------------------------------------------------------------------------------------*/
void Install_Kernel_Hooks(void)
{
    USE_LOCAL_EECORE_CONFIG;
    if (config->enforceLanguage) {
        Old_SetOsdConfigParam = GetSyscallHandler(__NR_SetOsdConfigParam);
        SetSyscall(__NR_SetOsdConfigParam, &hook_SetOsdConfigParam);
        Old_GetOsdConfigParam = GetSyscallHandler(__NR_GetOsdConfigParam);
        SetSyscall(__NR_GetOsdConfigParam, &hook_GetOsdConfigParam);
    }

    Old_SifSetDma = GetSyscallHandler(__NR_SifSetDma);
    SetSyscall(__NR_SifSetDma, &Hook_SifSetDma);

    Old_SifSetReg = GetSyscallHandler(__NR_SifSetReg);
    SetSyscall(__NR_SifSetReg, &Hook_SifSetReg);

    // If IGR is enabled hook ExecPS2 & CreateThread syscalls
    if (!(g_compat_mask & COMPAT_MODE_6)) {
        Old_CreateThread = GetSyscallHandler(__NR_CreateThread);
        SetSyscall(__NR_CreateThread, &Hook_CreateThread);

        Old_ExecPS2 = GetSyscallHandler(__NR__ExecPS2);
        SetSyscall(__NR__ExecPS2, &Hook_ExecPS2);
    }

    Old_Exit = GetSyscallHandler(__NR_KExit);
    SetSyscall(__NR_KExit, &Hook_Exit);
}

/*----------------------------------------------------------------------------------------------*/
/* Restore original SifSetDma, SifSetReg, LoadExecPS2, Exit syscalls in kernel. (Game loader)   */
/* Restore original CreateThread and ExecPS2 syscalls in kernel. (In Game Reset)                */
/*----------------------------------------------------------------------------------------------*/
void Remove_Kernel_Hooks(void)
{
    USE_LOCAL_EECORE_CONFIG;
    if (config->enforceLanguage) {
        SetSyscall(__NR_SetOsdConfigParam, Old_SetOsdConfigParam);
        SetSyscall(__NR_GetOsdConfigParam, Old_GetOsdConfigParam);
    }
    SetSyscall(__NR_SifSetDma, Old_SifSetDma);
    SetSyscall(__NR_SifSetReg, Old_SifSetReg);
    SetSyscall(__NR_KExit, Old_Exit);

    DI();
    ee_kmode_enter();

    unpatchEELOADCopy();
    unpatchInitUserMemory();

    ee_kmode_exit();
    EI();

    // If IGR is enabled unhook ExecPS2 & CreateThread syscalls
    if (!(g_compat_mask & COMPAT_MODE_6)) {
        SetSyscall(__NR_CreateThread, Old_CreateThread);
        SetSyscall(__NR__ExecPS2, Old_ExecPS2);
    }

    FlushCache(0);
    FlushCache(2);
}
