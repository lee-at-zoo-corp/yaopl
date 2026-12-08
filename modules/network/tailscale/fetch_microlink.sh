#!/bin/sh
set -eu

cd "$(dirname "$0")"
repo=https://github.com/CamM2325/microlink.git
commit=ebfd26ac770422f84492756efc298a11363d0f30
directory=microlink

if [ ! -d "$directory/.git" ]; then
    git init -q "$directory"
    git -C "$directory" remote add origin "$repo"
fi

git -C "$directory" sparse-checkout set components/microlink/components/wireguard_lwip components/microlink/src

if [ "$(git -C "$directory" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
    git -C "$directory" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$directory" checkout -q --detach "$commit"
fi
