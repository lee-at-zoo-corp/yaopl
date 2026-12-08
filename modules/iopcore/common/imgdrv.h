#ifndef OPL_IMGDRV_H
#define OPL_IMGDRV_H

#include <stdint.h>
#include "../../../include/sif_dma.h"

// Keep the IOP reset image separate from the console or emulator's host device.
#define IOP_IMAGE_DEVICE "opli"
#define IOP_IMAGE_PATH   IOP_IMAGE_DEVICE "0:"

// The EE locates these placeholders in the IRX before loading it on the IOP.
#define IOP_IMAGE_ADDRESS_PATCH      0xDEC1DEC1u
#define IOP_IMAGE_SIZE_PATCH         0xDEC2DEC2u
#define IOP_IMAGE_RESET_NOTICE_PATCH 0xDEC3DEC3u

typedef struct
{
    uint32_t acknowledgement;
    uint32_t reserved[3];
} IopImageResetNotice;

_Static_assert(sizeof(IopImageResetNotice) == SIF_DMA_ALIGNMENT, "The reset notice occupies one SIF quadword");

#endif
