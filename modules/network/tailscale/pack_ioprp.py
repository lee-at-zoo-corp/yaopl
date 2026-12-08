"""Pack the SMB reset image before the menu patches per-game CDVDMAN settings."""

import pathlib
import struct
import sys
import zlib


ROMDIR_ENTRY = struct.Struct("<10sHI")
ROMDIR_ALIGNMENT = 16


def align_offset(size):
    return (size + ROMDIR_ALIGNMENT - 1) // ROMDIR_ALIGNMENT * ROMDIR_ALIGNMENT


def build_image(template, replacements):
    entries = bytearray()
    image = bytearray()
    original_offset = 0
    cdvdman_offset = None

    for entry_offset in range(0, len(template) - ROMDIR_ENTRY.size + 1, ROMDIR_ENTRY.size):
        name, extinfo_size, size = ROMDIR_ENTRY.unpack_from(template, entry_offset)
        name = name.rstrip(b"\0")
        if not name:
            break
        if name == b"CDVDMAN":
            cdvdman_offset = len(image)

        # Preserve the declared EXTINFO size when the template omits its empty tail.
        data = replacements.get(name, template[original_offset:original_offset + size].ljust(size, b"\0"))
        entries += ROMDIR_ENTRY.pack(name, extinfo_size, len(data))
        image += data.ljust(align_offset(len(data)), b"\0")
        original_offset += align_offset(size)

    if cdvdman_offset is None:
        raise ValueError("The ROMDIR template has no CDVDMAN entry")
    image[:len(entries)] = entries
    return image, cdvdman_offset


if __name__ == "__main__":
    template, cdvdman, cdvdfsv, eesync, target = map(pathlib.Path, sys.argv[1:])
    image, cdvdman_offset = build_image(template.read_bytes(), {
        b"CDVDMAN": cdvdman.read_bytes(),
        b"CDVDFSV": cdvdfsv.read_bytes(),
        b"EESYNC": eesync.read_bytes(),
    })
    compressor = zlib.compressobj(level=9, wbits=-15)
    payload = compressor.compress(image) + compressor.flush()
    header = struct.pack("<4sIII", b"OPLI", len(image), len(payload), cdvdman_offset)
    target.write_bytes(header + payload.ljust(align_offset(len(payload)), b"\0"))
