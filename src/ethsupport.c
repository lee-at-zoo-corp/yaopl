#ifdef TAILSCALE
#include "include/tailscale.h"
#endif
#include "include/opl.h"
#include "include/lang.h"
#include "include/gui.h"
#include "include/supportbase.h"
#include "include/ethsupport.h"
#include "include/bdmsupport.h"
#include "include/util.h"
#include "include/renderman.h"
#include "include/themes.h"
#include "include/textures.h"
#include "include/ioman.h"
#include "include/system.h"
#include "include/extern_irx.h"
#include "include/cheatman.h"
#include "modules/iopcore/common/cdvd_config.h"

#define NEWLIB_PORT_AWARE
#include <fileXio_rpc.h> // fileXioDevctl(ethBase, SMB_***)
#include <ps2sdkapi.h>   // lseek64
#include <netman_rpc.h>

#include "include/nbns.h"
#include "httpclient.h"

// PS2SDK's ps2ip_rpc.h defines this ID but cannot be included with fileXio_rpc.h.
#define PS2IP_RPC_SERVICE 0xB0125F2

static char ethPrefix[40]; // Contains the full path to the folder where all the games are.
static char *ethBase;
static u8 smbServerIP[4];

typedef struct
{
    int addressType;
    int port;
    bool overlay;
    union
    {
        char hostname[SMB_HOSTNAME_SIZE];
        char netbios[sizeof(gPCShareNBAddress)];
        u8 ip[sizeof(smbServerIP)];
    } server;
    char share[sizeof(gPCShareName)];
    char user[sizeof(gPCUserName)];
    char password[sizeof(gPCPassword)];
    char prefix[sizeof(gETHPrefix)];
} SMBSettings;

static SMBSettings smbConnectedSettings;
static bool smbSessionActive;
static int ethULSizePrev = -2;
static time_t ethModifiedCDPrev;
static time_t ethModifiedDVDPrev;
static int ethGameCount = 0;
static unsigned char ethModulesLoaded = 0;
static bool ethDev9Initialized;
static bool smbModulesLoaded;
static unsigned char ethSMAPLoaded = 0; // Stays set after ethDeinitModules(): the SMAP driver stays resident.
static base_game_info_t *ethGames = NULL;

static struct ip4_addr lastIP;
static struct ip4_addr lastNM;
static struct ip4_addr lastGW;

// forward declaration
static item_list_t ethGameList;
static int ethWaitValidNetIFLinkState(void);
static int ethWaitValidDHCPState(void);
static int ethGetNetIFLinkStatus(void);
static int ethApplyNetIFConfig(void);
static int ethApplyIPConfig(bool renew_dhcp);
static int ethReadNetConfig(void);

static int ethInitSemaID = -1;

// Initializes locking semaphore for network support (not for just SMB support, but for the network subsystem).
static int ethInitSema(void)
{
    if (ethInitSemaID < 0) {
        if ((ethInitSemaID = sbCreateSemaphore()) < 0)
            return ethInitSemaID;
    }

    return 0;
}

static void ethReadSMBSettings(SMBSettings *settings)
{
    // Compare settings by value, including only the selected address field.
    memset(settings, 0, sizeof(*settings));
#ifdef TAILSCALE
    settings->overlay = tailscaleActive();
#endif
    settings->addressType = gPCShareAddressType;
    if (settings->overlay && settings->addressType == SMB_ADDRESS_NETBIOS)
        settings->addressType = SMB_ADDRESS_IP;

    switch (settings->addressType) {
        case SMB_ADDRESS_HOSTNAME:
            strcpy(settings->server.hostname, gPCShareHostname);
            break;
        case SMB_ADDRESS_NETBIOS:
            strcpy(settings->server.netbios, gPCShareNBAddress);
            break;
        default:
            for (size_t i = 0; i < sizeof(settings->server.ip); i++)
                settings->server.ip[i] = pc_ip[i];
            break;
    }
    settings->port = gPCPort;
    strcpy(settings->share, gPCShareName);
    strcpy(settings->user, gPCUserName);
    strcpy(settings->password, gPCPassword);
    strcpy(settings->prefix, gETHPrefix);
}

static bool ethSMBSettingsMatch(const SMBSettings *connected)
{
    SMBSettings current;
    ethReadSMBSettings(&current);
    return memcmp(connected, &current, sizeof(current)) == 0;
}

static bool ethSMBSessionMatches(void)
{
    return smbSessionActive && ethSMBSettingsMatch(&smbConnectedSettings);
}

static bool ethSMBConnectionCancelled(void)
{
#ifdef TAILSCALE
    return tailscaleDisconnecting();
#else
    return false;
#endif
}

static int ethResolveSMB(const SMBSettings *settings, u8 address[4])
{
#ifdef TAILSCALE
    if (settings->overlay) {
        TailscaleSmbStatus status;
        if (settings->addressType == SMB_ADDRESS_HOSTNAME) {
            status = tailscaleSelectSmbHostname(settings->server.hostname, settings->port, address);
        } else {
            memcpy(address, settings->server.ip, sizeof(settings->server.ip));
            status = tailscaleSelectSmb(address, settings->port);
        }

        switch (status) {
            case TAILSCALE_SMB_READY:
                return 0;
            case TAILSCALE_SMB_CONTROL:
                return ERROR_ETH_TAILSCALE_CONTROL;
            case TAILSCALE_SMB_PEER:
                return ERROR_ETH_TAILSCALE_PEER;
            case TAILSCALE_SMB_WIREGUARD:
                return ERROR_ETH_TAILSCALE_WIREGUARD;
            case TAILSCALE_SMB_TUNNEL:
            default:
                return ERROR_ETH_TAILSCALE_TUNNEL;
        }
    }
#endif

    if (settings->addressType == SMB_ADDRESS_HOSTNAME) {
        if (settings->server.hostname[0] == '\0' || HttpResolveIPv4(settings->server.hostname, address) != 0)
            return ERROR_ETH_SMB_CONN;
        return 0;
    }
    if (settings->addressType == SMB_ADDRESS_NETBIOS) {
        if (sysLoadModuleBuffer(&nbns_irx, size_nbns_irx, 0, NULL) < 0 ||
            nbnsInit() != 0 || nbnsFindName(settings->server.netbios, address) != 0)
            return ERROR_ETH_SMB_CONN;
        return 0;
    }

    memcpy(address, settings->server.ip, sizeof(settings->server.ip));
    return 0;
}

static void ethSMBConnect(void)
{
    unsigned char share_ip_address[4];
    smbLogOn_in_t logon;
    smbEcho_in_t echo;
    smbOpenShare_in_t openshare;
    int result;
    SMBSettings settings;
    smbSessionActive = false;
    ethReadSMBSettings(&settings);
    if (ethSMBConnectionCancelled())
        return;

    if (settings.prefix[0] != '\0')
        sprintf(ethPrefix, "%s%s\\", ethBase, settings.prefix);
    else
        strcpy(ethPrefix, ethBase);

    // open tcp connection with the server / logon to SMB server
    result = ethResolveSMB(&settings, share_ip_address);
    if (ethSMBConnectionCancelled())
        return;
    if (result != 0) {
        gNetworkStartup = result;
        return;
    }
    sprintf(logon.serverIP, "%u.%u.%u.%u", share_ip_address[0], share_ip_address[1], share_ip_address[2], share_ip_address[3]);
    logon.serverPort = settings.port;
    strncpy(logon.User, settings.user, sizeof(logon.User));

    if (settings.password[0] != '\0') {
        smbGetPasswordHashes_in_t passwd;
        smbGetPasswordHashes_out_t passwdhashes;

        // we'll try to generate hashed password first
        strncpy(passwd.password, settings.password, sizeof(passwd.password));

        if (fileXioDevctl(ethBase, SMB_DEVCTL_GETPASSWORDHASHES, (void *)&passwd, sizeof(passwd), (void *)&passwdhashes, sizeof(passwdhashes)) == 0) {
            // hash generated okay, can use
            memcpy((void *)logon.Password, (void *)&passwdhashes, sizeof(passwdhashes));
            logon.PasswordType = HASHED_PASSWORD;
            memcpy((void *)openshare.Password, (void *)&passwdhashes, sizeof(passwdhashes));
            openshare.PasswordType = HASHED_PASSWORD;
        } else {
            // failed hashing, failback to plaintext
            strncpy(logon.Password, settings.password, sizeof(logon.Password));
            logon.PasswordType = PLAINTEXT_PASSWORD;
            strncpy(openshare.Password, settings.password, sizeof(openshare.Password));
            openshare.PasswordType = PLAINTEXT_PASSWORD;
        }
    } else {
        logon.PasswordType = NO_PASSWORD;
        openshare.PasswordType = NO_PASSWORD;
    }

    if (ethSMBConnectionCancelled())
        return;
    result = fileXioDevctl(ethBase, SMB_DEVCTL_LOGON, (void *)&logon, sizeof(logon), NULL, 0);
#ifdef TAILSCALE
    if (result == -SMB_DEVCTL_LOGON_ERR_CONN && settings.overlay &&
        tailscaleRetrySmbOverDerp(share_ip_address, settings.port) && !ethSMBConnectionCancelled())
        result = fileXioDevctl(ethBase, SMB_DEVCTL_LOGON, (void *)&logon, sizeof(logon), NULL, 0);
#endif
    if (ethSMBConnectionCancelled())
        return;
    if (result >= 0) {
        // SMB server alive test
        strcpy(echo.echo, "ALIVE ECHO TEST");
        echo.len = strlen("ALIVE ECHO TEST");

        if (settings.addressType == SMB_ADDRESS_NETBIOS && ethSMBSettingsMatch(&settings)) {
            for (size_t i = 0; i < sizeof(share_ip_address); i++)
                pc_ip[i] = share_ip_address[i];
        }

        result = fileXioDevctl(ethBase, SMB_DEVCTL_ECHO, (void *)&echo, sizeof(echo), NULL, 0);
        if (ethSMBConnectionCancelled())
            return;
        if (result >= 0) {
            gNetworkStartup = ERROR_ETH_SMB_OPENSHARE;

            if (settings.share[0] != '\0') {
                strcpy(openshare.ShareName, settings.share);
                if (fileXioDevctl(ethBase, SMB_DEVCTL_OPENSHARE, (void *)&openshare, sizeof(openshare), NULL, 0) < 0)
                    return;
                if (ethSMBConnectionCancelled())
                    return;
                gNetworkStartup = 0;
            }
            memcpy(smbServerIP, share_ip_address, sizeof(smbServerIP));
            memcpy(&smbConnectedSettings, &settings, sizeof(settings));
            ethULSizePrev = -2;
            smbSessionActive = true;
        } else {
            gNetworkStartup = ERROR_ETH_SMB_ECHO;
        }
    } else {
        gNetworkStartup = (result == -SMB_DEVCTL_LOGON_ERR_CONN) ? ERROR_ETH_SMB_CONN : ERROR_ETH_SMB_LOGON;
    }
}

static void ethSMBDisconnect(void)
{
    // Logoff also closes the share and releases the socket on failure.
    fileXioDevctl(ethBase, SMB_DEVCTL_LOGOFF, NULL, 0, NULL, 0);
}

#ifdef TAILSCALE
void ethCloseSMB(void)
{
    if (smbModulesLoaded)
        ethSMBDisconnect();
}
#endif

static void EthStatusCheckCb(s32 alarm_id, u16 time, void *common)
{
    iSignalSema(*(int *)common);
}

static int WaitValidNetState(int (*checkingFunction)(void))
{
    int SemaID, retry_cycles, status;
    ee_sema_t SemaData;

    // Wait for a valid network status;
    SemaData.option = SemaData.attr = 0;
    SemaData.init_count = 0;
    SemaData.max_count = 1;
    if ((SemaID = CreateSema(&SemaData)) < 0)
        return SemaID;

    for (retry_cycles = 0; (status = checkingFunction()) == 0; retry_cycles++) {
        SetAlarm(1000 * rmGetHsync(), &EthStatusCheckCb, &SemaID);
        WaitSema(SemaID);

        if (retry_cycles >= 30) // 30s = 30*1000ms
        {
            DeleteSema(SemaID);
            return -1;
        }
    }

    DeleteSema(SemaID);
    return status < 0 ? status : 0;
}

static int ethWaitValidNetIFLinkState(void)
{
    return WaitValidNetState(&ethGetNetIFLinkStatus);
}

static int ethWaitValidDHCPState(void)
{
    return WaitValidNetState(&ethGetDHCPStatus);
}

static int ethInitApplyConfig(bool renew_dhcp)
{
    LOG("ETHSUPPORT ApplyConfig\n");

    // Applying a new link mode can take the link down while it renegotiates.
    if (ethWaitValidNetIFLinkState() != 0 || ethApplyNetIFConfig() != 0 ||
        ethWaitValidNetIFLinkState() != 0) {
        gNetworkStartup = ERROR_ETH_LINK_FAIL;
        return ERROR_ETH_LINK_FAIL;
    }

    int result = ethApplyIPConfig(renew_dhcp);
    if (ps2_ip_use_dhcp && (result < 0 || ethWaitValidDHCPState() != 0)) {
        gNetworkStartup = ERROR_ETH_DHCP_FAIL;
        return ERROR_ETH_DHCP_FAIL;
    }

    if (result < 0) {
        gNetworkStartup = ERROR_ETH_MODULE_NETIF_FAILURE;
        return ERROR_ETH_MODULE_NETIF_FAILURE;
    }

    return 0;
}

int ethApplyConfig(void)
{
    int ret;

    WaitSema(ethInitSemaID);
    ret = ethInitApplyConfig(false);
    SignalSema(ethInitSemaID);

    return ret;
}

static void ethInitSMB(void)
{
    int ret;

    if (ethSMBConnectionCancelled())
        return;
    WaitSema(ethInitSemaID);
    ret = ethInitApplyConfig(false);
    SignalSema(ethInitSemaID);

    if (ethSMBConnectionCancelled())
        return;
    if (ret != 0) {
        ethDisplayErrorStatus();
        return;
    }

    // connect
    ethSMBConnect();
    if (ethSMBConnectionCancelled())
        return;

    if (gNetworkStartup == 0 && ethSMBSessionMatches()) {
        // update Themes
        char path[256];
        sprintf(path, "%sTHM", ethPrefix);
        thmAddElements(path, "\\", 1);

        sprintf(path, "%sLNG", ethPrefix);
        lngAddLanguages(path, "\\", ethGameList.mode);

        sbCreateFolders(ethPrefix, 1);
    } else if (gPCShareName[0] || gNetworkStartup != ERROR_ETH_SMB_OPENSHARE) {
        ethDisplayErrorStatus();
    }
}

static bool ethRpcReady(unsigned int service)
{
    SifRpcClientData_t probe ALIGNED(64) = {0};
    return sysBindRpc(&probe, service) == 0;
}

static int ethLoadModules(void)
{
    if (ethModulesLoaded)
        return 0;

    // The UDPBD driver and the SMAP driver cannot share the network adapter.
    if (gEnableUDPBD || bdmUDPBDLoaded()) {
        gNetworkStartup = ERROR_ETH_MODULE_UDPBD_ACTIVE;
        return -1;
    }

    if (!ethDev9Initialized) {
        sysInitDev9();
        ethDev9Initialized = true;
    }

    // The SDK initializers wait indefinitely for an absent RPC service.
    LOG("[NETMAN]:\n");
    if (sysLoadModuleBuffer(&netman_irx, size_netman_irx, 0, NULL) < 0 ||
        !ethRpcReady(NETMAN_RPC_NUMBER) || NetManInit() != 0)
        goto failed;

    LOG("[SMSUTILS, SMAP]:\n");
    if (sysLoadModuleBuffer(&smsutils_irx, size_smsutils_irx, 0, NULL) < 0 ||
        sysLoadModuleBuffer(&smap_irx, size_smap_irx, 0, NULL) < 0)
        goto failed;
    ethSMAPLoaded = 1;
    // Give SMAP a chance to apply the link mode before the IP stack starts.
    ethApplyNetIFConfig();

    LOG("[PS2IP, PS2IPS]:\n");
    if (sysLoadModuleBuffer(&ps2ip_irx, size_ps2ip_irx, 0, NULL) < 0 ||
        sysLoadModuleBuffer(&ps2ips_irx, size_ps2ips_irx, 0, NULL) < 0 ||
        !ethRpcReady(PS2IP_RPC_SERVICE) || ps2ip_init() != 0)
        goto failed;

    LOG("[HTTPCLIENT]:\n");
    if (sysLoadModuleBuffer(&httpclient_irx, size_httpclient_irx, 0, NULL) < 0 ||
        HttpInit() != 0)
        goto failed;

    ethModulesLoaded = 1;
    return 0;

failed:
    gNetworkStartup = ERROR_ETH_MODULE_NETIF_FAILURE;
    return -1;
}

void ethDeinitModules(void)
{
    if (ethDev9Initialized) {
        if (ethInitSemaID >= 0)
            WaitSema(ethInitSemaID);

        if (ethModulesLoaded)
            ethReadNetConfig(); // Keep the underlay settings for the game.
        HttpDeinit();
        nbnsDeinit();
        NetManDeinit();
        ethModulesLoaded = 0;
        smbModulesLoaded = false;
        smbSessionActive = false;
        memset(&smbConnectedSettings, 0, sizeof(smbConnectedSettings));
        gNetworkStartup = ERROR_ETH_NOT_STARTED;

        if (ethInitSemaID >= 0) {
            DeleteSema(ethInitSemaID);
            ethInitSemaID = -1;
        }

        ps2ip_deinit();
    }
}

int ethSMAPIsLoaded(void)
{
    return ethSMAPLoaded;
}

int ethLoadInitModules(void)
{
    int ret;

    if ((ret = ethInitSema()) < 0)
        return ret;

    WaitSema(ethInitSemaID);

    if ((ret = ethLoadModules()) == 0) {
        ret = ethInitApplyConfig(false);
    }

    SignalSema(ethInitSemaID);

    return ret;
}

int ethRenewDHCP(void)
{
    if (ethInitSema() < 0)
        return ERROR_ETH_MODULE_NETIF_FAILURE;

    WaitSema(ethInitSemaID);
    const int startup = gNetworkStartup;
    int result = ethLoadModules();
    result = result == 0 ? ethInitApplyConfig(true) : gNetworkStartup;
    gNetworkStartup = startup;
    SignalSema(ethInitSemaID);

    return result;
}

void ethDisplayErrorStatus(void)
{
    switch (gNetworkStartup) {
        case 0: // No error
            break;
        case ERROR_ETH_MODULE_NETIF_FAILURE:
            setErrorMessageWithCode(_STR_NETWORK_STARTUP_ERROR_NETIF, gNetworkStartup);
            break;
        case ERROR_ETH_MODULE_UDPBD_ACTIVE:
            setErrorMessageWithCode(_STR_NETWORK_UDPBD_ACTIVE, gNetworkStartup);
            break;
        case ERROR_ETH_SMB_CONN:
            setErrorMessageWithCode(_STR_NETWORK_STARTUP_ERROR_CONN, gNetworkStartup);
            break;
        case ERROR_ETH_SMB_LOGON:
            setErrorMessageWithCode(_STR_NETWORK_STARTUP_ERROR_LOGON, gNetworkStartup);
            break;
        case ERROR_ETH_SMB_OPENSHARE:
            setErrorMessageWithCode(_STR_NETWORK_STARTUP_ERROR_SHARE, gNetworkStartup);
            break;
        case ERROR_ETH_SMB_LISTSHARES:
            setErrorMessageWithCode(_STR_NETWORK_SHARE_LIST_ERROR, gNetworkStartup);
            break;
        case ERROR_ETH_SMB_LISTGAMES:
            setErrorMessageWithCode(_STR_NETWORK_GAMES_LIST_ERROR, gNetworkStartup);
            break;
        case ERROR_ETH_TAILSCALE_CONTROL:
            setErrorMessageWithCode(_STR_NETWORK_TAILSCALE_CONTROL, gNetworkStartup);
            break;
        case ERROR_ETH_TAILSCALE_PEER:
            setErrorMessageWithCode(_STR_NETWORK_TAILSCALE_PEER, gNetworkStartup);
            break;
        case ERROR_ETH_TAILSCALE_TUNNEL:
            setErrorMessageWithCode(_STR_NETWORK_TAILSCALE_TUNNEL, gNetworkStartup);
            break;
        case ERROR_ETH_TAILSCALE_WIREGUARD:
            setErrorMessageWithCode(_STR_NETWORK_TAILSCALE_WIREGUARD, gNetworkStartup);
            break;
        case ERROR_ETH_LINK_FAIL:
            LOG("ETH: Unable to get valid link status.\n");
            setErrorMessageWithCode(_STR_NETWORK_ERROR_LINK_FAIL, gNetworkStartup);
            break;
        case ERROR_ETH_DHCP_FAIL:
            LOG("ETH: Unable to get valid IP address via DHCP.\n");
            setErrorMessageWithCode(_STR_NETWORK_ERROR_DHCP_FAIL, gNetworkStartup);
            break;
        default:
            setErrorMessageWithCode(_STR_NETWORK_STARTUP_ERROR, gNetworkStartup);
    }
}

static void smbLoadModules(void)
{
    int ret;

    LOG("SMBSUPPORT LoadModules\n");

    WaitSema(ethInitSemaID);
    ret = ethLoadModules();
    SignalSema(ethInitSemaID);

    if (ret == 0) {
        gNetworkStartup = ERROR_ETH_MODULE_SMBMAN_FAILURE;
        LOG("[SMBMAN]:\n");
        if (sysLoadModuleBuffer(&smbman_irx, size_smbman_irx, 0, NULL) >= 0) {
            smbModulesLoaded = true;

            LOG("SMBSUPPORT Modules loaded\n");
            ethInitSMB();
            return;
        }
    }

    ethDisplayErrorStatus();
}

void ethInit(item_list_t *itemList)
{
    if (ethInitSema() < 0)
        return;

    smbSessionActive = false;
    if (smbModulesLoaded) {
        LOG("ETHSUPPORT Re-Init\n");
        gNetworkStartup = ERROR_ETH_SMB_CONN;
        thmRemoveElements(ethBase);
        lngRemoveLanguages(ethBase);
        ethULSizePrev = -2;
        ethGameCount = 0;
        ioPutRequest(IO_CUSTOM_SIMPLEACTION, &ethInitSMB);
    } else {
        LOG("ETHSUPPORT Init\n");
        ethBase = "smb0:";
        ethULSizePrev = -2;
        ethModifiedCDPrev = 0;
        ethModifiedDVDPrev = 0;
        ethGameCount = 0;
        ethGames = NULL;
        configGetInt(configGetByType(CONFIG_OPL), "eth_frames_delay", &ethGameList.delay);
        gNetworkStartup = ERROR_ETH_NOT_STARTED;
        ioPutRequest(IO_CUSTOM_SIMPLEACTION, &smbLoadModules);
        ethGameList.enabled = 1;
    }
}

item_list_t *ethGetObject(int initOnly)
{
    if (initOnly && !ethGameList.enabled)
        return NULL;
    return &ethGameList;
}

void ethInvalidateSMB(void)
{
    if (!ethGameList.enabled)
        return;

    // Drop the previous list without sending requests to the old server.
    smbSessionActive = false;
    memset(&smbConnectedSettings, 0, sizeof(smbConnectedSettings));
    gNetworkStartup = ERROR_ETH_NOT_STARTED;
    ethULSizePrev = -2;
    ethGameCount = 0;
    ioPutRequest(IO_MENU_UPDATE_DEFFERED, &ethGameList.mode);
}

bool ethInvalidateChangedSMBSettings(void)
{
    if (!smbSessionActive || ethSMBSessionMatches())
        return false;

    ethInvalidateSMB();
    return true;
}

static int ethNeedsUpdate(item_list_t *itemList)
{
    int result;

    result = 0;

    if (ethULSizePrev == -2)
        result = 1;

    if (!ethSMBSessionMatches())
        return result || ethGameCount != 0;

    if (gNetworkStartup == 0) {
        struct stat st;
        char path[256];

        sprintf(path, "%sCD", ethPrefix);
        if (stat(path, &st) != 0)
            st.st_mtime = 0;
        if (ethModifiedCDPrev != st.st_mtime) {
            ethModifiedCDPrev = st.st_mtime;
            result = 1;
        }

        sprintf(path, "%sDVD", ethPrefix);
        if (stat(path, &st) != 0)
            st.st_mtime = 0;
        if (ethModifiedDVDPrev != st.st_mtime) {
            ethModifiedDVDPrev = st.st_mtime;
            result = 1;
        }

        if (!sbIsSameSize(ethPrefix, ethULSizePrev))
            result = 1;
    }

    return result;
}

static int ethUpdateGameList(item_list_t *itemList)
{
    if (!ethSMBSessionMatches()) {
        ethGameCount = 0;
        ethULSizePrev = -1;
        return 0;
    }

    if (smbConnectedSettings.share[0]) {
        if (gNetworkStartup != 0)
            return 0;

        if ((sbReadList(&ethGames, ethPrefix, &ethULSizePrev, &ethGameCount)) < 0) {
            gNetworkStartup = ERROR_ETH_SMB_LISTGAMES;
            ethDisplayErrorStatus();
        }
    } else {
        int i, count;
        ShareEntry_t sharelist[128];
        smbGetShareList_in_t getsharelist;

        if (gNetworkStartup < ERROR_ETH_SMB_OPENSHARE)
            return 0;

        getsharelist.EE_addr = (void *)&sharelist[0];
        getsharelist.maxent = 128;

        count = fileXioDevctl(ethBase, SMB_DEVCTL_GETSHARELIST, (void *)&getsharelist, sizeof(getsharelist), NULL, 0);
        if (count > 0) {
            free(ethGames);
            ethGames = (base_game_info_t *)malloc(sizeof(base_game_info_t) * count);
            for (i = 0; i < count; i++) {
                LOG("ETHSUPPORT Share found: %s\n", sharelist[i].ShareName);
                base_game_info_t *g = &ethGames[i];
                memcpy(g->name, sharelist[i].ShareName, sizeof(g->name));
                g->name[31] = '\0';
                sprintf(g->startup, "SHARE");
                g->extension[0] = '\0';
                g->parts = 0x00;
                g->media = 0x00;
                g->format = GAME_FORMAT_USBLD;
                g->sizeMB = 0;
            }
            ethGameCount = count;
        } else if (count < 0) {
            gNetworkStartup = ERROR_ETH_SMB_LISTSHARES;
            ethDisplayErrorStatus();
        }
    }
    return ethGameCount;
}

static int ethGetGameCount(item_list_t *itemList)
{
    return ethSMBSessionMatches() ? ethGameCount : 0;
}

static void *ethGetGame(item_list_t *itemList, int id)
{
    return (void *)&ethGames[id];
}

static char *ethGetGameName(item_list_t *itemList, int id)
{
    return ethGames[id].name;
}

static int ethGetGameNameLength(item_list_t *itemList, int id)
{
    if (ethGames[id].format != GAME_FORMAT_USBLD)
        return ISO_GAME_NAME_MAX + 1;
    else
        return UL_GAME_NAME_MAX + 1;
}

static char *ethGetGameStartup(item_list_t *itemList, int id)
{
    return ethGames[id].startup;
}

static void ethDeleteGame(item_list_t *itemList, int id)
{
    sbDelete(&ethGames, ethPrefix, "\\", ethGameCount, id);
    ethULSizePrev = -2;
}

static void ethRenameGame(item_list_t *itemList, int id, char *newName)
{
    sbRename(&ethGames, ethPrefix, "\\", ethGameCount, id, newName);
    ethULSizePrev = -2;
}

static void ethLaunchGame(item_list_t *itemList, int id, config_set_t *configSet)
{
    if (!ethSMBSessionMatches() || id < 0 || id >= ethGameCount) {
        guiMsgBox(_l(_STR_SMB_RECONNECT_REQUIRED), 0, NULL);
        return;
    }

    const SMBSettings connection = smbConnectedSettings;
    int i, compatmask;
    int EnablePS2Logo = 0;
    int result;
    char filename[32], partname[256];
    base_game_info_t *game = &ethGames[id];
    struct cdvdman_settings_smb *settings;
    u32 layer1_start, layer1_offset;
    unsigned short int layer1_part;

    if (!connection.share[0]) {
        memcpy(gPCShareName, game->name, sizeof(gPCShareName));
        smbSessionActive = false;
        gNetworkStartup = ERROR_ETH_SMB_CONN;
        ethULSizePrev = -2;
        ethGameCount = 0;
        ioPutRequest(IO_MENU_UPDATE_DEFFERED, &ethGameList.mode); // clear the share list
        ioPutRequest(IO_CUSTOM_SIMPLEACTION, &ethInitSMB);
        ioPutRequest(IO_MENU_UPDATE_DEFFERED, &ethGameList.mode); // reload the game list
        return;
    }

#ifdef TAILSCALE
    if (connection.overlay && !tailscaleSmbReady(smbServerIP, connection.port)) {
        guiMsgBox(_l(_STR_SMB_RECONNECT_REQUIRED), 0, NULL);
        return;
    }
#endif
    char vmc_name[32];
    int vmc_id, size_mcemu_irx = 0;
    smb_vmc_infos_t smb_vmc_infos;
    vmc_superblock_t vmc_superblock;

    for (vmc_id = 0; vmc_id < 2; vmc_id++) {
        memset(&smb_vmc_infos, 0, sizeof(smb_vmc_infos_t));
        configGetVMC(configSet, vmc_name, sizeof(vmc_name), vmc_id);
        if (vmc_name[0]) {
            if (sysCheckVMC(ethPrefix, "\\", vmc_name, 0, &vmc_superblock) > 0) {
                smb_vmc_infos.flags = vmc_superblock.mc_flag & 0xFF;
                smb_vmc_infos.flags |= 0x100;
                smb_vmc_infos.specs.page_size = vmc_superblock.page_size;
                smb_vmc_infos.specs.block_size = vmc_superblock.pages_per_block;
                smb_vmc_infos.specs.card_size = vmc_superblock.pages_per_cluster * vmc_superblock.clusters_per_card;
                smb_vmc_infos.active = 1;
                smb_vmc_infos.fid = 0xFFFF;
                if (connection.prefix[0])
                    snprintf(smb_vmc_infos.fname, sizeof(smb_vmc_infos.fname), "%s\\VMC\\%s.bin", connection.prefix, vmc_name);
                else
                    snprintf(smb_vmc_infos.fname, sizeof(smb_vmc_infos.fname), "VMC\\%s.bin", vmc_name);
            } else {
                char error[256];
                snprintf(error, sizeof(error), _l(_STR_ERR_VMC_CONTINUE), vmc_name, (vmc_id + 1));
                if (!guiMsgBox(error, 1, NULL))
                    return;
            }
        }

        static int mcemuSlots[2];
        int slotWord = sbMcemuSlotWord(&smb_mcemu_irx, size_smb_mcemu_irx, vmc_id, mcemuSlots);
        if (slotWord >= 0) {
            if (smb_vmc_infos.active)
                size_mcemu_irx = size_smb_mcemu_irx;
            memcpy(&((u32 *)&smb_mcemu_irx)[slotWord], &smb_vmc_infos, sizeof(smb_vmc_infos_t));
        }
    }

    if (gRememberLastPlayed) {
        configSetStr(configGetByType(CONFIG_LAST), "last_played", game->startup);
        saveConfig(CONFIG_LAST, 0);
    }

    compatmask = sbPrepare(game, configSet, size_smb_cdvdman_irx, smb_cdvdman_irx, &i);

    if ((result = sbLoadCheats(ethPrefix, game->startup, configSet)) < 0) {
        switch (result) {
            case -ENOENT:
                guiWarning(_l(_STR_NO_CHEATS_FOUND), 10);
                break;
            default:
                guiWarning(_l(_STR_ERR_CHEATS_LOAD_FAILED), 10);
        }
    }

    settings = (struct cdvdman_settings_smb *)((u8 *)(&smb_cdvdman_irx) + i);
    if (connection.overlay)
        settings->common.flags |= IOPCORE_SMB_TAILSCALE;

    switch (game->format) {
        case GAME_FORMAT_OLD_ISO:
            snprintf(settings->filename, sizeof(settings->filename), "%s.%s%s", game->startup, game->name, game->extension);
            break;
        case GAME_FORMAT_ISO:
            snprintf(settings->filename, sizeof(settings->filename), "%s%s", game->name, game->extension);
            break;
        default: // USBExtreme format.
            snprintf(settings->filename, sizeof(settings->filename), "ul.%08X.%s", USBA_crc32(game->name), game->startup);
            settings->common.flags |= IOPCORE_SMB_FORMAT_USBLD;
    }

    sprintf(settings->smb_ip, "%u.%u.%u.%u", smbServerIP[0], smbServerIP[1], smbServerIP[2], smbServerIP[3]);
    settings->smb_port = connection.port;
    strcpy(settings->smb_share, connection.share);
    strcpy(settings->smb_prefix, connection.prefix);
    strcpy(settings->smb_user, connection.user);
    strcpy(settings->smb_password, connection.password);

    // Sum the size of all parts, for CDVDMAN's out-of-bounds read emulation.
    u64 isoTotalBytes = 0;
    int part;
    for (part = 0; part < game->parts; part++) {
        sbCreatePath(game, partname, ethPrefix, "\\", part);
        int fd = open(partname, O_RDONLY, 0666);
        if (fd >= 0) {
            isoTotalBytes += lseek64(fd, 0, SEEK_END);
            close(fd);
        }
    }

    // Initialize layer 1 information.
    sbCreatePath(game, partname, ethPrefix, "\\", 0);

    if (gPS2Logo) {
        int fd = open(partname, O_RDONLY, 0666);
        if (fd >= 0) {
            EnablePS2Logo = CheckPS2Logo(fd, 0);
            close(fd);
        }
    }

    layer1_start = sbGetISO9660MaxLBA(partname);

    // Real media size; the ISO9660 PVD cannot be trusted for this (badly mastered
    // discs understate it and read data past the end of the volume by raw LBA).
    settings->common.mediaLsnCount = sbGetMediaLsnCount(partname, isoTotalBytes);

    switch (game->format) {
        case GAME_FORMAT_USBLD:
            layer1_part = layer1_start / 0x80000;
            layer1_offset = layer1_start % 0x80000;
            sbCreatePath(game, partname, ethPrefix, "\\", layer1_part);
            break;
        default: // Raw ISO9660 disc image; one part.
            layer1_part = 0;
            layer1_offset = layer1_start;
    }

    if (sbProbeISO9660(partname, game, layer1_offset) != 0) {
        layer1_start = 0;
        LOG("DVD detected.\n");
    } else {
        layer1_start -= 16;
        LOG("DVD-DL layer 1 @ part %u sector 0x%lx.\n", layer1_part, layer1_offset);
    }
    settings->common.layer1_start = layer1_start;

    if (configGetStrCopy(configSet, CONFIG_ITEM_ALTSTARTUP, filename, sizeof(filename)) == 0)
        strcpy(filename, game->startup);

    struct TailscaleGameLaunch launch = {.cdvdman_settings_offset = i};
#ifdef TAILSCALE
    TailscalePeer game_peer;
    if (connection.overlay) {
        if (!tailscalePrepareGamePeer(smbServerIP, connection.port, &game_peer)) {
            guiMsgBox(_l(_STR_SMB_RECONNECT_REQUIRED), 0, NULL);
            return;
        }
        launch.peer = &game_peer;
    }
#endif
    deinit(NO_EXCEPTION, ETH_MODE); // CAREFUL: deinit will call ethCleanUp, so ethGames/game will be freed

    settings->common.fakemodule_flags |= FAKE_MODULE_FLAG_DEV9;
    settings->common.fakemodule_flags |= FAKE_MODULE_FLAG_SMAP;

    // Size the ZSO cache and the read-ahead buffer for Tailscale ISOs.
    settings->common.zso_cache = smbCacheSize;

    sysLaunchLoaderElf(filename, "ETH_MODE", size_smb_cdvdman_irx, smb_cdvdman_irx, size_mcemu_irx, smb_mcemu_irx, EnablePS2Logo, compatmask, launch.peer != NULL ? &launch : NULL);
}

static config_set_t *ethGetConfig(item_list_t *itemList, int id)
{
    if (!ethSMBSessionMatches() || id < 0 || id >= ethGameCount)
        return NULL;
    return sbPopulateConfig(&ethGames[id], ethPrefix, "\\", NULL);
}

static int ethGetImage(item_list_t *itemList, char *folder, int isRelative, char *value, char *suffix, GSTEXTURE *resultTex, short psm)
{
    char path[256];
    if (isRelative)
        snprintf(path, sizeof(path), "%s%s\\%s_%s", ethPrefix, folder, value, suffix);
    else
        snprintf(path, sizeof(path), "%s%s_%s", folder, value, suffix);
    return texDiscoverLoad(resultTex, path, -1);
}

static int ethGetTextId(item_list_t *itemList)
{
    return _STR_NET_GAMES;
}

static int ethGetIconId(item_list_t *itemList)
{
    return ETH_ICON;
}

// This may be called, even if ethInit() was not.
static void ethCleanUp(item_list_t *itemList, int exception)
{
    if (ethGameList.enabled) {
        LOG("ETHSUPPORT CleanUp\n");

        free(ethGames);

        // disconnect from the active SMB session
        if ((exception & UNMOUNT_EXCEPTION) == 0)
            ethSMBDisconnect();
    }

    // UI may have initialized modules outside of ETH mode, so deinitialize regardless of the enabled status.
    ethDeinitModules();
}

// This may be called, even if ethInit() was not.
static void ethShutdown(item_list_t *itemList)
{
    if (ethGameList.enabled) {
        LOG("ETHSUPPORT Shutdown\n");

        free(ethGames);

        // disconnect from the active SMB session
        ethSMBDisconnect();
    }

    // UI may have initialized modules outside of ETH mode, so deinitialize regardless of the enabled status.
    ethDeinitModules();

    // Only shut down dev9 from here, if it was initialized from here before.
    if (ethDev9Initialized) {
        sysShutdownDev9();
        ethDev9Initialized = false;
    }
}

static int ethCheckVMC(item_list_t *itemList, char *name, int createSize)
{
    return sysCheckVMC(ethPrefix, "\\", name, createSize, NULL);
}

static char *ethGetPrefix(item_list_t *itemList)
{
    return ethPrefix;
}

static item_list_t ethGameList = {
    ETH_MODE, 1, 0, 0, MENU_MIN_INACTIVE_FRAMES, ETH_MODE_UPDATE_DELAY, NULL, NULL, &ethGetTextId, &ethGetPrefix, &ethInit, &ethNeedsUpdate,
    &ethUpdateGameList, &ethGetGameCount, &ethGetGame, &ethGetGameName, &ethGetGameNameLength, &ethGetGameStartup, &ethDeleteGame, &ethRenameGame,
    &ethLaunchGame, &ethGetConfig, &ethGetImage, &ethCleanUp, &ethShutdown, &ethCheckVMC, &ethGetIconId};

static int ethReadNetConfig(void)
{
    t_ip_info ip_info;
    int result;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstrict-aliasing"
    if ((result = ps2ip_getconfig("sm0", &ip_info)) >= 0 && ip_info.netif_name[0] != '\0') {
        lastIP = *(struct ip4_addr *)&ip_info.ipaddr;
        lastNM = *(struct ip4_addr *)&ip_info.netmask;
        lastGW = *(struct ip4_addr *)&ip_info.gw;
    } else {
        result = -1;
        ip4_addr_set_zero(&lastIP);
        ip4_addr_set_zero(&lastNM);
        ip4_addr_set_zero(&lastGW);
    }
#pragma GCC diagnostic pop

    return result;
}

int ethGetNetConfig(u8 *ip_address, u8 *netmask, u8 *gateway)
{
    int result;

    // Read a cached copy of the settings, if this is read after deinitialization.
    result = ethModulesLoaded ? ethReadNetConfig() : -1;
    ip_address[0] = ip4_addr1(&lastIP);
    ip_address[1] = ip4_addr2(&lastIP);
    ip_address[2] = ip4_addr3(&lastIP);
    ip_address[3] = ip4_addr4(&lastIP);

    netmask[0] = ip4_addr1(&lastNM);
    netmask[1] = ip4_addr2(&lastNM);
    netmask[2] = ip4_addr3(&lastNM);
    netmask[3] = ip4_addr4(&lastNM);

    gateway[0] = ip4_addr1(&lastGW);
    gateway[1] = ip4_addr2(&lastGW);
    gateway[2] = ip4_addr3(&lastGW);
    gateway[3] = ip4_addr4(&lastGW);

    return result;
}

int ethGetDHCPLease(u8 *ip_address, u8 *netmask, u8 *gateway, u8 *dns)
{
    if (!ethModulesLoaded || ethGetDHCPStatus() != 1 || ethGetNetConfig(ip_address, netmask, gateway) < 0)
        return -1;

    const struct ip4_addr *server = dns_getserver(0);
    dns[0] = ip4_addr1(server);
    dns[1] = ip4_addr2(server);
    dns[2] = ip4_addr3(server);
    dns[3] = ip4_addr4(server);
    return 0;
}

static int ethApplyNetIFConfig(void)
{
    int mode, result;
    static int CurrentMode = NETMAN_NETIF_ETH_LINK_MODE_AUTO;

    switch (gETHOpMode) {
        case ETH_OP_MODE_100M_FDX:
            mode = NETMAN_NETIF_ETH_LINK_MODE_100M_FDX;
            break;
        case ETH_OP_MODE_100M_HDX:
            mode = NETMAN_NETIF_ETH_LINK_MODE_100M_HDX;
            break;
        case ETH_OP_MODE_10M_FDX:
            mode = NETMAN_NETIF_ETH_LINK_MODE_10M_FDX;
            break;
        case ETH_OP_MODE_10M_HDX:
            mode = NETMAN_NETIF_ETH_LINK_MODE_10M_HDX;
            break;
        default:
            mode = NETMAN_NETIF_ETH_LINK_MODE_AUTO;
    }

    if (CurrentMode != mode) {
        if ((result = NetManSetLinkMode(mode)) == 0)
            CurrentMode = mode;
    } else
        result = 0;

    return result;
}

static int ethGetNetIFLinkStatus(void)
{
    return (NetManIoctl(NETMAN_NETIF_IOCTL_GET_LINK_STATUS, NULL, 0, NULL, 0) == NETMAN_NETIF_ETH_LINK_STATE_UP);
}

static int ethApplyIPConfig(bool renew_dhcp)
{
    t_ip_info ip_info;
    struct ip4_addr ipaddr, netmask, gw, dns;
    const struct ip4_addr *dns_curr;
    int result;

    if ((result = ps2ip_getconfig("sm0", &ip_info)) >= 0) {
        if (ip_info.netif_name[0] == '\0')
            return -ENODEV;

        // Disabling DHCP releases the old lease. Enabling it again starts a new request.
        if (renew_dhcp && ip_info.dhcp_enabled) {
            ip_info.dhcp_enabled = 0;
            result = ps2ip_setconfig(&ip_info);
            if (result < 0)
                return result;
        }

        IP4_ADDR(&ipaddr, ps2_ip[0], ps2_ip[1], ps2_ip[2], ps2_ip[3]);
        IP4_ADDR(&netmask, ps2_netmask[0], ps2_netmask[1], ps2_netmask[2], ps2_netmask[3]);
        IP4_ADDR(&gw, ps2_gateway[0], ps2_gateway[1], ps2_gateway[2], ps2_gateway[3]);
        IP4_ADDR(&dns, ps2_dns[0], ps2_dns[1], ps2_dns[2], ps2_dns[3]);
        dns_curr = dns_getserver(0);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstrict-aliasing"
        // Check if it's the same. Otherwise, apply the new configuration.
        if ((ps2_ip_use_dhcp != ip_info.dhcp_enabled) || (!ps2_ip_use_dhcp &&
                                                          (!ip_addr_cmp(&ipaddr, (struct ip4_addr *)&ip_info.ipaddr) ||
                                                           !ip_addr_cmp(&netmask, (struct ip4_addr *)&ip_info.netmask) ||
                                                           !ip_addr_cmp(&gw, (struct ip4_addr *)&ip_info.gw) ||
                                                           !ip_addr_cmp(&dns, dns_curr)))) {
            if (ps2_ip_use_dhcp) {
                ip4_addr_set_zero((struct ip4_addr *)&ip_info.ipaddr);
                ip4_addr_set_zero((struct ip4_addr *)&ip_info.netmask);
                ip4_addr_set_zero((struct ip4_addr *)&ip_info.gw);
                // lwIP only replaces the DNS server slots supplied by a lease.
                for (u8 server = 0; server < DNS_MAX_SERVERS; server++)
                    dns_setserver(server, NULL);

                ip_info.dhcp_enabled = 1;
            } else {
                ip_addr_set((struct ip4_addr *)&ip_info.ipaddr, &ipaddr);
                ip_addr_set((struct ip4_addr *)&ip_info.netmask, &netmask);
                ip_addr_set((struct ip4_addr *)&ip_info.gw, &gw);

                ip_info.dhcp_enabled = 0;
            }

            result = ps2ip_setconfig(&ip_info);
            if (result >= 0 && !ps2_ip_use_dhcp) {
                dns_setserver(0, &dns);
                for (u8 server = 1; server < DNS_MAX_SERVERS; server++)
                    dns_setserver(server, NULL);
            }
        } else
            result = 0;
#pragma GCC diagnostic pop
    }

    return result;
}

int ethGetDHCPStatus(void)
{
    t_ip_info ip_info;
    int result;

    if ((result = ps2ip_getconfig("sm0", &ip_info)) >= 0) {
        if (ip_info.netif_name[0] != '\0' && ip_info.dhcp_enabled) {
            // lwIP keeps the assigned address during renewal and rebinding.
            result = ip_info.ipaddr.s_addr != 0 &&
                     (ip_info.dhcp_status == DHCP_STATE_BOUND ||
                      ip_info.dhcp_status == DHCP_STATE_RENEWING ||
                      ip_info.dhcp_status == DHCP_STATE_REBINDING);
        } else
            result = -1;
    }

    return result;
}
