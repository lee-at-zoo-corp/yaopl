#!/bin/sh
set -eu

cd "$(dirname "$0")"

fetch()
{
    repository=$1
    revision=$2
    directory=$3
    if [ ! -d "$directory/.git" ]; then
        git init -q "$directory"
        git -C "$directory" remote add origin "$repository"
    fi
    if [ "$(git -C "$directory" rev-parse HEAD 2>/dev/null || true)" != "$revision" ]; then
        git -C "$directory" fetch -q --depth 1 origin "$revision"
        git -C "$directory" checkout -q --detach "$revision"
    fi
}

fetch https://github.com/DaveGamble/cJSON.git c859b25da02955fef659d658b8f324b5cde87be3 cjson
fetch https://github.com/nayuki/QR-Code-generator.git 720f62bddb7226106071d4728c292cb1df519ceb qrcode
