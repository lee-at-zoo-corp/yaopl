#include <stdio.h>
#include <sysclib.h>
#include <loadcore.h>
#include <ioman.h>
#include <errno.h>
#include <sifman.h>
#include <thbase.h>

#include "../common/imgdrv.h"

#define MODNAME "imgdrv"
IRX_ID(MODNAME, 1, 1);

unsigned int ioprpimg = IOP_IMAGE_ADDRESS_PATCH;
int ioprpsiz = IOP_IMAGE_SIZE_PATCH;
unsigned int reset_notice_address = IOP_IMAGE_RESET_NOTICE_PATCH;
const char name[] = IOP_IMAGE_DEVICE;

int dummy_fs()
{
    return 0;
}

int lseek_fs(iop_file_t *fd, int offset, int whence)
{
    if (whence == SEEK_END) {
        return ioprpsiz;
    } else {
        return 0;
    }
}

static int notifyEeBeforeReset(void)
{
    unsigned int address = reset_notice_address;
    if (address == 0 || address == IOP_IMAGE_RESET_NOTICE_PATCH)
        return 0;
    reset_notice_address = 0;

    static IopImageResetNotice notice __attribute__((aligned(SIF_DMA_ALIGNMENT)));
    static volatile IopImageResetNotice reply __attribute__((aligned(SIF_DMA_ALIGNMENT)));
    notice.acknowledgement = (uint32_t)(uintptr_t)&reply;
    reply.acknowledgement = 0;
    SifDmaTransfer_t transfer = {
        .src = &notice,
        .dest = (void *)(uintptr_t)address,
        .size = sizeof(notice),
    };

    // UDNL has read the last image. Give the EE time to drain its writes
    // to the old IOP before UDNL replaces the contents of IOP memory.
    enum { RESET_NOTICE_TIMEOUT_US = 1000 * 1000, RESET_NOTICE_INTERVAL_US = 1000 };
    int dma = 0;
    for (unsigned int elapsed = 0; elapsed < RESET_NOTICE_TIMEOUT_US; elapsed += RESET_NOTICE_INTERVAL_US) {
        if (dma == 0)
            dma = sceSifSetDma(&transfer, 1);
        if (reply.acknowledgement != 0)
            return 0;
        DelayThread(RESET_NOTICE_INTERVAL_US);
    }
    return -ETIMEDOUT;
}

int read_fs(iop_file_t *fd, void *buffer, int size)
{
    memcpy(buffer, (void *)ioprpimg, size);
    // UDNL can replace the IOP without closing the final image descriptor.
    if (size >= ioprpsiz) {
        int result = notifyEeBeforeReset();
        if (result < 0)
            return result;
    }
    return size;
}

int close_fs(iop_file_t *fd)
{
    DelDrv(name);
    return notifyEeBeforeReset();
}

typedef struct _iop_device_tm
{
    const char *name;
    unsigned int type;
    unsigned int version; /* Not so sure about this one.  */
    const char *desc;
    struct _iop_device_ops_tm *ops;
} iop_device_tm_t;

typedef struct _iop_device_ops_tm
{
    int (*init)(iop_device_t *);
    int (*deinit)(iop_device_t *);
    int (*format)(iop_file_t *);
    int (*open)(iop_file_t *, const char *, int);
    int (*close)(iop_file_t *);
    int (*read)(iop_file_t *, void *, int);
    int (*write)(iop_file_t *, void *, int);
    int (*lseek)(iop_file_t *, unsigned long, int);
} iop_device_ops_tm_t;

IOMAN_RETURN_VALUE_IMPL(0);

iop_device_ops_t my_device_ops =
    {
        IOMAN_RETURN_VALUE(0), // init
        IOMAN_RETURN_VALUE(0), // deinit
        NULL,                  // dummy_fs,// format
        IOMAN_RETURN_VALUE(0), // open_fs,// open
        close_fs,              // close
        read_fs,               // read
        NULL,                  // dummy_fs,// write
        lseek_fs,              // lseek
                               /*
                       dummy_fs, // ioctl
                       dummy_fs, // remove
                       dummy_fs, // mkdir
                       dummy_fs, // rmdir
                       dummy_fs, // dopen
                       dummy_fs, // dclose
                       dummy_fs, // dread
                       dummy_fs, // getstat
                       dummy_fs, // chstat
                       */
};

iop_device_t my_device = {
    name,
    IOP_DT_FS,
    1,
    name,
    &my_device_ops};

int _start(int argc, char **argv)
{
    return AddDrv(&my_device) < 0 ? MODULE_NO_RESIDENT_END : MODULE_RESIDENT_END;
}
