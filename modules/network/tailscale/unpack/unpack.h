#ifndef OPL_UNPACK_H
#define OPL_UNPACK_H

#include <stdint.h>

#define OPL_UNPACK_RPC 0x4f50505a
#define OPL_PACKED_IRX_MAGIC UINT32_C(0x5a4c504f) // The bytes "OPLZ" in little-endian order.

// The on-disk header written by pack_irx.py. The reserved words pad it so
// the compressed bytes start at a SIF DMA boundary.
typedef struct
{
    uint32_t magic;
    uint32_t unpacked_size;
    uint32_t reserved[2];
} PackedIrxHeader;

typedef struct
{
    unsigned int source;
    unsigned int source_size;
    unsigned int destination;
    unsigned int destination_size;
} PackedIrx;

#endif
