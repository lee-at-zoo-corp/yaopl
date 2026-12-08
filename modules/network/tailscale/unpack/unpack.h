#ifndef OPL_UNPACK_H
#define OPL_UNPACK_H

#include <stdint.h>

#define OPL_UNPACK_RPC 0x4f50505a
#define OPL_PACKED_IRX_MAGIC UINT32_C(0x5a4c504f) // The bytes "OPLZ" in little-endian order.
#define OPL_PACKED_IOPRP_MAGIC UINT32_C(0x494c504f) // The bytes "OPLI" in little-endian order.
#define OPL_MAX_UNPACKED_BYTES (256u * 1024u)

// The on-disk header written by pack_irx.py. The reserved words pad it so
// the compressed bytes start at a SIF DMA boundary.
typedef struct
{
    uint32_t magic;
    uint32_t unpacked_size;
    uint32_t reserved[2];
} PackedIrxHeader;

// The DEFLATE stream is padded to a SIF DMA boundary. The menu appends
// the game-specific CDVDMAN bytes to that boundary before launching EE core.
typedef struct
{
    uint32_t magic;
    uint32_t unpacked_size;
    uint32_t compressed_size;
    uint32_t patch_offset;
} PackedIopImageHeader;

typedef struct
{
    unsigned int source;
    unsigned int source_size;
    unsigned int destination;
    unsigned int destination_size;
} PackedIrx;

#endif
