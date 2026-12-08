#!/bin/bash
set -eu

# Use the SMB driver from the PS2SDK pinned by compilation.yml.
repo=modules/network/smbman/ps2sdk
commit=329e2bb43287e16af16c4dde1c614e2662c24468
if [ ! -d "$repo/.git" ]; then
    git init -q "$repo"
    git -C "$repo" remote add origin https://github.com/ps2dev/ps2sdk.git
    git -C "$repo" sparse-checkout set iop/network/smbman
fi
if [ "$(git -C "$repo" rev-parse --verify HEAD 2>/dev/null || true)" != "$commit" ] ||
   [ ! -f "$repo/iop/network/smbman/src/smb.c" ]; then
    git -C "$repo" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$repo" checkout -q "$commit"
fi
