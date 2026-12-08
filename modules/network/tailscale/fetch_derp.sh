#!/bin/sh
set -eu

cd "$(dirname "$0")"
if [ ! -f bearssl/inc/bearssl.h ]; then
    work=$(mktemp -d ./bearssl-fetch.XXXXXXXX)
    trap 'rm -rf "$work"' EXIT
    wget -q -O "$work/bearssl.tar.gz" https://www.bearssl.org/bearssl-0.6.tar.gz
    echo "6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14  $work/bearssl.tar.gz" | sha256sum -c
    python3 -m tarfile -e "$work/bearssl.tar.gz" "$work"
    mv "$work/bearssl-0.6" bearssl
    rm -rf "$work"
fi

if [ ! -f puff/puff.c ] || [ ! -f puff/puff.h ]; then
    work=$(mktemp -d ./puff-fetch.XXXXXXXX)
    trap 'rm -rf "$work"' EXIT
    upstream=https://raw.githubusercontent.com/madler/zlib/v1.3.2/contrib/puff
    wget -q -O "$work/puff.c" "$upstream/puff.c"
    wget -q -O "$work/puff.h" "$upstream/puff.h"
    echo "4247d373526e74d9ec5ae7a81dee201133d0679f500db9726fe6e54963e7d5ae  $work/puff.c" | sha256sum -c
    echo "969b7be2a930db0cdcb19b0e5b29ae6741f5a8f663b6dba6d647e12ec60cfa8e  $work/puff.h" | sha256sum -c
    mkdir -p puff
    mv "$work/puff.c" "$work/puff.h" puff/
fi
