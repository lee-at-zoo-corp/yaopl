"""Pack an IOP module for the in-game loader's DEFLATE RPC."""

import pathlib
import struct
import sys
import zlib

source, target = map(pathlib.Path, sys.argv[1:])
module = source.read_bytes()
compressor = zlib.compressobj(level=9, wbits=-15)
payload = compressor.compress(module) + compressor.flush()
target.write_bytes(struct.pack("<4sI8x", b"OPLZ", len(module)) + payload)
