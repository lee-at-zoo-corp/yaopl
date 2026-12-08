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
#ifdef TAILSCALE
#include "tailscale_crypto.h"
#include "../../modules/network/tailscale/unpack/unpack.h"
#endif
#ifdef EE_SMB
#include "ee_smb.h"
#include "asm.h"
#endif
#include "../../include/sif_dma.h"
#include "../../modules/iopcore/common/imgdrv.h"
#include "../../modules/iopcore/common/oplsmb.h"

extern int _iop_reboot_count;
static int imgdrv_offset_ioprpimg = 0;
static int imgdrv_offset_ioprpsiz = 0;
static int imgdrv_offset_reset_notice;
#ifdef EE_SMB
static IopImageResetNotice reset_notice __attribute__((section(".bss.ee_smb_boot"), aligned(64)));
#endif
#ifdef TAILSCALE
static bool unpack_loaded;
#endif

// cpu_ticks() reads COP0 Count, which advances once per EE CPU cycle.
#define EE_COUNT_TICKS_PER_SECOND (2u * kBUSCLK)
#define TAILSCALE_RPC_BIND_TIMEOUT_SECONDS 1u
#define TAILSCALE_HANDOFF_TIMEOUT_MS       250u
#define TAILSCALE_DIRECT_TIMEOUT_SECONDS  24u
enum { IOP_RESET_LOADER_ARG_SIZE = sizeof("rom0:UDNL") };

static SifRpcClientData_t tailscale_rpc __attribute__((aligned(64)));
static u32 tailscale_rpc_result __attribute__((aligned(64)));
static SifRpcClientData_t handoff_rpc __attribute__((aligned(64)));
static volatile bool handoff_complete;
static TailscaleHandoff tailscale_handoff;

static void finishTailscaleHandoff(void *unused)
{
    (void)unused;
    handoff_complete = true;
}

static void refreshTailscaleHandoff(void)
{
    if (tailscale_rpc.server == NULL || SifCheckStatRpc(&handoff_rpc))
        return;

    static TailscaleHandoff snapshot __attribute__((aligned(64)));
    handoff_rpc = tailscale_rpc;
    handoff_complete = false;
    if (SifCallRpc(&handoff_rpc, TAILSCALE_RPC_HANDOFF, SIF_RPC_M_NOWAIT, NULL, 0,
                   &snapshot, sizeof(snapshot), finishTailscaleHandoff, NULL) < 0)
        return;

    // A game can reset the IOP while the old network worker is stalled.
    // Keep the last good snapshot if that worker cannot answer promptly.
    const u32 timeout = (EE_COUNT_TICKS_PER_SECOND / 1000u) * TAILSCALE_HANDOFF_TIMEOUT_MS;
    const u32 start = cpu_ticks();
    while (!handoff_complete && (u32)(cpu_ticks() - start) < timeout)
        nopdelay();
    if (handoff_complete && snapshot.unix_time >= tailscale_handoff.unix_time)
        tailscale_handoff = snapshot;
}

static void rememberTailscaleHandoff(void)
{
    refreshTailscaleHandoff();
    tailscale_rpc.server = NULL;
}

static int waitTailscaleTunnel(unsigned int timeout_seconds)
{
    u32 previous = cpu_ticks();
    u64 elapsed_ticks = 0;
    const u64 timeout_ticks = (u64)EE_COUNT_TICKS_PER_SECOND * timeout_seconds;
    do {
        if (SifCallRpc(&tailscale_rpc, TAILSCALE_RPC_STATUS, 0, NULL, 0,
                       &tailscale_rpc_result, sizeof(tailscale_rpc_result), NULL, NULL) < 0)
            return 0;
        if ((s32)tailscale_rpc_result > 0)
            return (s32)tailscale_rpc_result;
        nopdelay();

        // Count wraps about every 14.6 seconds. Each poll adds a wrap-safe delta.
        u32 current = cpu_ticks();
        elapsed_ticks += (u32)(current - previous);
        previous = current;
    } while (elapsed_ticks < timeout_ticks);
    return 0;
}

static int startTailscale(const TailscalePeer *peer)
{
    static TailscalePeer input __attribute__((aligned(64)));
    memset(&tailscale_rpc, 0, sizeof(tailscale_rpc));
    memset(&handoff_rpc, 0, sizeof(handoff_rpc));
    input = *peer;
    tailscaleApplyHandoff(&input, &tailscale_handoff);
    // A game can reset the IOP more than once while keeping the same EE config.
    static u32 reset_serial;
    reset_serial++;
    for (unsigned int i = 0; i < sizeof(reset_serial); i++)
        input.random_seed[i] ^= reset_serial >> (i * 8);

#ifdef TAILSCALE
    input.ee_crypto_request = 0;
    input.ee_crypto_generation = 0;
    if (set_reg_disabled)
        input.ee_crypto_request = tailscaleEeCryptoStart(g_ee_core_config.tailscaleCryptoWorkspace,
                                                          &input.ee_crypto_generation);
#endif

    if (LoadOPLModule(OPL_MODULE_ID_TAILSCALE, 0, 0, NULL) < 0)
        return 0;
    u32 start = cpu_ticks();
    do {
        if (SifBindRpc(&tailscale_rpc, TAILSCALE_RPC_ID, 0) >= 0 && tailscale_rpc.server != NULL)
            break;
        nopdelay();
    } while ((u32)(cpu_ticks() - start) < EE_COUNT_TICKS_PER_SECOND * TAILSCALE_RPC_BIND_TIMEOUT_SECONDS);
    if (tailscale_rpc.server == NULL ||
        SifCallRpc(&tailscale_rpc, TAILSCALE_RPC_START, 0, &input, sizeof(input),
                   &tailscale_rpc_result, sizeof(tailscale_rpc_result), NULL, NULL) < 0 ||
        tailscale_rpc_result != 0) {
        memset(&input, 0, sizeof(input));
        tailscale_rpc.server = NULL;
        return 0;
    }
    memset(&input, 0, sizeof(input));

    bool has_relay = peer->relays[0].port != 0 || peer->relays[1].port != 0;
    return waitTailscaleTunnel(has_relay ? TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS : TAILSCALE_DIRECT_TIMEOUT_SECONDS);
}

static void formatEeAddress(char address[9], uint32_t value)
{
    static const char hex[] = "0123456789abcdef";
    for (unsigned int digit = 0; digit < 8; digit++)
        address[digit] = hex[(value >> (4 * (7 - digit))) & 0xf];
    address[8] = '\0';
}

static bool loadSmbSession(uint32_t address)
{
    char args[9];
    if (address != 0)
        formatEeAddress(args, address);

    int mod_result = OPL_SMB_INIT_FAILED;
    return LoadOPLModuleResult(OPL_MODULE_ID_SMBINIT, 0, address != 0 ? sizeof(args) : 0,
                               address != 0 ? args : NULL, &mod_result) >= 0 &&
           (mod_result & OPL_SMB_INIT_FAILED) == 0;
}

#ifdef EE_SMB
static __attribute__((section(".text.ee_smb_boot"))) int configureEeTcpTransport(bool tailnet, uint32_t ring)
{
    if (!tailnet) {
        char args[10] = {'L'};
        formatEeAddress(args + 1, ring);
        int result = OPL_SMB_INIT_FAILED;
        if (LoadOPLModuleResult(OPL_MODULE_ID_SMBINIT, 0, sizeof(args), args, &result) < 0 ||
            (result & OPL_SMB_INIT_FAILED))
            return -1;
        // Remove the lifecycle bits from the IOP bridge's aligned address.
        return result & ~(SIF_DMA_ALIGNMENT - 1);
    }

    EeTcpTransportAddress input __attribute__((aligned(64))) = {.ring = ring};
    if (SifCallRpc(&tailscale_rpc, TAILSCALE_RPC_EE_TCP, 0, &input, sizeof(input),
                   &tailscale_rpc_result, sizeof(tailscale_rpc_result), NULL, NULL) < 0)
        return -1;
    return (int)tailscale_rpc_result;
}
#ifdef TAILSCALE
static void pollTailscaleLink(void *context)
{
    for (unsigned int i = 0; i < TAILSCALE_CRYPTO_SLOTS; i++) {
        if (!tailscaleEeCryptoPoll(context, true))
            break;
    }
}

static const void *receiveTailscaleSlot(void *context, unsigned int slot)
{
    TailscaleCryptoWorkspace *workspace = context;
    return slot < TAILSCALE_CRYPTO_SLOTS ? workspace->requests[slot].packet.output.plaintext : NULL;
}
#endif
#endif

#ifdef EE_SMB
static __attribute__((noinline, section(".text.ee_smb_boot"))) bool startEeSmb(const struct EECoreConfig_t *config)
{
    int ring = configureEeTcpTransport(config->useTailscale, EeTcpReceiveRing());
    if (ring > 0) {
        EeTcpConfig tcp = {
            .local = config->eeTcpLocal,
            .netmask = config->eeTcpNetmask,
            .gateway = config->eeTcpGateway,
            .source_port = EE_TCP_LAN_FIRST_PORT + (cpu_ticks() / (EE_COUNT_TICKS_PER_SECOND / 1000u)) % EE_TCP_LAN_PORT_COUNT,
            .receive_slots = config->useTailscale ? EE_TCP_TAILSCALE_RX_SLOTS : EE_TCP_LAN_RX_SLOTS,
            .manual = true,
            .pending = EeSmbPending,
            .service = EeSmbService,
        };
#ifdef TAILSCALE
        if (config->useTailscale) {
            const uint8_t netmask[] = {255, 192, 0, 0};
            memcpy(&tcp.local, config->tailscalePeer.local, sizeof(tcp.local));
            memcpy(&tcp.netmask, netmask, sizeof(tcp.netmask));
            tcp.gateway = 0;
            tcp.source_port = 0;
            if (set_reg_disabled && config->tailscaleCryptoWorkspace != NULL) {
                tcp.link_context = config->tailscaleCryptoWorkspace;
                tcp.claim_link = tailscaleEeCryptoUseTcpWorker;
                tcp.poll_link = pollTailscaleLink;
                tcp.receive_slot = receiveTailscaleSlot;
            }
        }
#endif
        uint32_t request = EeSmbStart();
        if (EeTcpStart(ring, &tcp) && loadSmbSession(request)) {
            return true;
        }
        EeTcpPause();
        if (configureEeTcpTransport(config->useTailscale, 0) < 0)
            return false;
    }
    return false;
}
#endif

static bool openSmbSession(const struct EECoreConfig_t *config)
{
#ifdef EE_SMB
    if (config->useEeSmb)
        return startEeSmb(config);
#endif
    return loadSmbSession(0);
}

static bool startSmb(const struct EECoreConfig_t *config)
{
    int path = config->useTailscale ? startTailscale(&config->tailscalePeer) : 0;
    if (config->useTailscale && path == 0)
        return false;

    if (!openSmbSession(config)) {
        if (path != TAILSCALE_STATUS_DIRECT ||
            SifCallRpc(&tailscale_rpc, TAILSCALE_RPC_USE_DERP, 0, NULL, 0, &tailscale_rpc_result,
                       sizeof(tailscale_rpc_result), NULL, NULL) < 0 || tailscale_rpc_result != 0 ||
            waitTailscaleTunnel(TAILSCALE_DERP_TUNNEL_TIMEOUT_SECONDS) != TAILSCALE_STATUS_DERP ||
            !openSmbSession(config))
            return false;
    }
    if (path > 0)
        refreshTailscaleHandoff();
    return true;
}

#ifdef TAILSCALE
static bool loadUnpackModule(void)
{
    if (!unpack_loaded) {
        int status = -1;
        unpack_loaded = LoadOPLModuleResult(OPL_MODULE_ID_UNPACK, 0, 0, NULL, &status) >= 0 && status == 0;
    }
    return unpack_loaded;
}

static void *loadPackedIopImage(const PackedIopImageHeader *header, unsigned int *size)
{
    const unsigned int compressed_size = header->compressed_size;
    const unsigned int unpacked_size = header->unpacked_size;
    const unsigned int patch_offset = header->patch_offset;
    if (compressed_size == 0 || compressed_size > *size - sizeof(*header) ||
        unpacked_size == 0 || unpacked_size > OPL_MAX_UNPACKED_BYTES)
        return NULL;

    const unsigned int patch_start = sizeof(*header) + SIF_DMA_ROUND_UP(compressed_size);
    if (patch_start >= *size || patch_offset >= unpacked_size ||
        patch_offset % SIF_DMA_ALIGNMENT != 0)
        return NULL;
    const unsigned int patch_size = *size - patch_start;
    if (patch_size % SIF_DMA_ALIGNMENT != 0 || patch_size > unpacked_size - patch_offset ||
        !loadUnpackModule())
        return NULL;

    void *buffer = SifAllocIopHeap(SIF_DMA_ROUND_UP(unpacked_size));
    if (buffer == NULL)
        return NULL;
    if (UnpackToIop(buffer, unpacked_size, header + 1, compressed_size) != 0) {
        SifFreeIopHeap(buffer);
        return NULL;
    }

    CopyToIop((void *)((const u8 *)header + patch_start), patch_size, (u8 *)buffer + patch_offset);
    *size = unpacked_size;
    return buffer;
}
#endif

static void stopIopNetwork(void)
{
#ifdef TAILSCALE
    tailscaleEeCryptoPause();
#endif
#ifdef EE_SMB
    if (g_ee_core_config.useEeSmb)
        EeTcpPause();
#endif
}

static bool ResetIopSpecial(const char *args, unsigned int arglen)
{
    USE_LOCAL_EECORE_CONFIG;
    if (!config->useEeSmb || arglen == 0)
        stopIopNetwork();

    int i;
    void *pIOP_buffer, *IOPRP_img, *imgdrv_irx;
    unsigned int CommandLen, size_IOPRP_img, size_imgdrv_irx;
    char command[RESET_ARG_MAX + sizeof(IOP_IMAGE_PATH) + 1];

    if (arglen > 0) {
        strncpy(command, args, arglen);
        command[arglen] = '\0'; /* In a normal IOP reset process, the IOP reset command line will be NULL-terminated properly somewhere.
                        Since we're now taking things into our own hands, NULL terminate it here.
                        Some games like SOCOM3 will use a command line that isn't NULL terminated, resulting in things like "cdrom0:\RUN\IRX\DNAS300.IMGG;1" */
        _strcpy(&command[arglen + 1], IOP_IMAGE_PATH);
        CommandLen = arglen + sizeof(IOP_IMAGE_PATH);
    } else {
        _strcpy(command, IOP_IMAGE_PATH);
        CommandLen = sizeof(IOP_IMAGE_PATH) - 1;
    }

    if (GetOPLModInfo(OPL_MODULE_ID_IOPRP, &IOPRP_img, &size_IOPRP_img) != 0 ||
        GetOPLModInfo(OPL_MODULE_ID_IMGDRV, &imgdrv_irx, &size_imgdrv_irx) != 0)
        return false;

    if (imgdrv_offset_reset_notice == 0) {
        for (i = 0; i + sizeof(u32) <= size_imgdrv_irx; i += sizeof(u32)) {
            u32 word = *(const u32 *)((const u8 *)imgdrv_irx + i);
            if (word == IOP_IMAGE_ADDRESS_PATCH)
                imgdrv_offset_ioprpimg = i;
            if (word == IOP_IMAGE_SIZE_PATCH)
                imgdrv_offset_ioprpsiz = i;
            if (word == IOP_IMAGE_RESET_NOTICE_PATCH)
                imgdrv_offset_reset_notice = i;
        }
    }

    if (imgdrv_offset_ioprpimg == 0 || imgdrv_offset_ioprpsiz == 0 || imgdrv_offset_reset_notice == 0)
        return false;

#ifdef TAILSCALE
    const PackedIopImageHeader *image = IOPRP_img;
    if (size_IOPRP_img > sizeof(*image) && image->magic == OPL_PACKED_IOPRP_MAGIC) {
        pIOP_buffer = loadPackedIopImage(image, &size_IOPRP_img);
    } else
#endif
    {
        const unsigned int length_rounded = SIF_DMA_ROUND_UP(size_IOPRP_img);
        pIOP_buffer = SifAllocIopHeap(length_rounded);
        if (pIOP_buffer != NULL)
            CopyToIop(IOPRP_img, length_rounded, pIOP_buffer);
    }
    if (pIOP_buffer == NULL)
        return false;

    *(void **)(UNCACHED_SEG(&((unsigned char *)imgdrv_irx)[imgdrv_offset_ioprpimg])) = pIOP_buffer;
    *(u32 *)(UNCACHED_SEG(&((unsigned char *)imgdrv_irx)[imgdrv_offset_ioprpsiz])) = size_IOPRP_img;

#ifdef EE_SMB
    bool wait_for_network = config->useEeSmb && arglen > 0;
    volatile IopImageResetNotice *published = UNCACHED_SEG(&reset_notice);
    if (wait_for_network) {
        reset_notice.acknowledgement = 0;
        SifWriteBackDCache(&reset_notice, sizeof(reset_notice));
    }
    *(u32 *)UNCACHED_SEG((u8 *)imgdrv_irx + imgdrv_offset_reset_notice) =
        wait_for_network ? (u32)(uintptr_t)&reset_notice : 0;
#endif

    int module_result = -1;
    if (LoadMemModule(0, imgdrv_irx, size_imgdrv_irx, 0, NULL, &module_result) < 0 || module_result != 0) {
        SifFreeIopHeap(pIOP_buffer);
        return false;
    }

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
#ifdef EE_SMB
        if (wait_for_network && published->acknowledgement != 0) {
            uint32_t address = published->acknowledgement;
            stopIopNetwork();
            if (EeTcpValidIopBuffer(address, sizeof(reset_notice))) {
                // This DMA follows any queued TCP or crypto writes to the old IOP.
                reset_notice.acknowledgement = 1;
                SifWriteBackDCache(&reset_notice, sizeof(reset_notice));
                CopyToIop(&reset_notice, sizeof(reset_notice), (void *)(uintptr_t)address);
            }
            wait_for_network = false;
        }
        if (wait_for_network && EeTcpIsManual())
            EeTcpPump();
#endif
    }
    stopIopNetwork();

    SifInitRpc(0);
    SifInitIopHeap();
    LoadFileInit();
    sbv_patch_enable_lmb();

    DPRINTF("Loading extra IOP modules...\n");
#ifdef TAILSCALE
    unpack_loaded = false;
    if (config->useTailscale && !loadUnpackModule())
        return false;
#endif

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
        case ETH_MODE: {
#ifndef __LOAD_DEBUG_MODULES
            int mod_result = -1;
            if (LoadOPLModule(OPL_MODULE_ID_SMSTCPIP, 0, 0, NULL) < 0 ||
                LoadOPLModuleResult(OPL_MODULE_ID_SMAP, 0, g_ipconfig_len, g_ipconfig, &mod_result) < 0 || mod_result != 0)
                return false;
#endif
            return startSmb(config);
        }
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
    return true;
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
    rememberTailscaleHandoff();

    iop_reboot_count++;

    // Reseting IOP.
    while (!Reset_Iop("", 0)) {
        ;
    }
    while (!SifIopSync()) {
        ;
    }

#ifdef TAILSCALE
    unpack_loaded = false;
#endif
    SifInitRpc(0);
    SifInitIopHeap();
    LoadFileInit();
    sbv_patch_enable_lmb();

    // UDNL reads a game's IOPRP from cdrom0 using the first SMB session.
    // That session must keep serving reads while the second reset is prepared.
    bool load_game_image = arglen > IOP_RESET_LOADER_ARG_SIZE && arglen <= RESET_ARG_MAX;
    int ready = ResetIopSpecial(NULL, 0);
    if (!ready)
        goto finish;
    if (EnableDebug)
        DBGCOL(0x00A5FF, IOPMGR, "ResetIopSpecial (without args) finished!");

    if (load_game_image) {
        rememberTailscaleHandoff();
        ready = ResetIopSpecial(arg + IOP_RESET_LOADER_ARG_SIZE, arglen - IOP_RESET_LOADER_ARG_SIZE);
        if (!ready)
            goto finish;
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

#ifdef EE_SMB
    if (set_reg_disabled && config->useEeSmb)
        ready = EeTcpStartWorker();
#endif

finish:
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

    return ready;
}

/*----------------------------------------------------------------------------------------*/
/* Reset IOP. This function replaces SifIopReset from the PS2SDK                          */
/*----------------------------------------------------------------------------------------*/
int Reset_Iop(const char *arg, int mode)
{
    stopIopNetwork();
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
