#include <loadcore.h>
#include <irx.h>
#include <sysclib.h>

#include "oplsmb.h"

#define MODNAME "smb_init"
IRX_ID(MODNAME, 1, 1);

int _start(int argc, char *argv[])
{
    if (argc > 1 && argv[1][0] == 'L') {
        int ring = smb_ConfigureEeLan(strtoul(argv[1] + 1, NULL, 16));
        return MODULE_NO_RESIDENT_END | (ring < 0 ? OPL_SMB_INIT_FAILED : ring);
    }
    u32 ee_address = argc > 1 ? strtoul(argv[1], NULL, 16) : 0;
    if (smb_EnableEeClient(ee_address) < 0)
        return MODULE_NO_RESIDENT_END | OPL_SMB_INIT_FAILED;

    int result = smb_NegotiateProt();
    return MODULE_NO_RESIDENT_END | (result < 0 ? OPL_SMB_INIT_FAILED : 0);
}
