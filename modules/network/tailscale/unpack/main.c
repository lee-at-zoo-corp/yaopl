#include "irx_imports.h"
#include "unpack.h"

#include <puff.h>
#include <stdint.h>

IRX_ID("oplunpack", 1, 0);

static PackedIrx request __attribute__((aligned(64)));
static int result __attribute__((aligned(64)));

static void *unpack(int command, void *data, int size)
{
    result = -1;
    if (command != 1 || size != sizeof(PackedIrx))
        return &result;

    const PackedIrx *input = data;
    unsigned long consumed = input->source_size;
    unsigned long produced = input->destination_size;
    if (input->source == 0 || input->source >= 0x200000 || consumed > 0x200000 - input->source ||
        input->destination == 0 || input->destination >= 0x200000 || produced > 0x200000 - input->destination ||
        (input->source < input->destination + produced && input->destination < input->source + consumed))
        return &result;

    int status = puff((void *)(uintptr_t)input->destination, &produced, (const void *)(uintptr_t)input->source, &consumed);
    if (status == 0 && produced == input->destination_size && consumed == input->source_size)
        result = 0;
    return &result;
}

static void worker(void *unused)
{
    (void)unused;
    static SifRpcDataQueue_t queue;
    static SifRpcServerData_t server;
    sceSifInitRpc(0);
    sceSifSetRpcQueue(&queue, GetThreadId());
    sceSifRegisterRpc(&server, OPL_UNPACK_RPC, unpack, &request, NULL, NULL, &queue);
    sceSifRpcLoop(&queue);
}

int _start(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    iop_thread_t thread = {.attr = TH_C, .thread = worker, .priority = 52, .stacksize = 0x1400};
    int id = CreateThread(&thread);
    if (id < 0)
        return MODULE_NO_RESIDENT_END;
    if (StartThread(id, NULL) == 0)
        return MODULE_RESIDENT_END;
    DeleteThread(id);
    return MODULE_NO_RESIDENT_END;
}
