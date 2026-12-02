#!/usr/bin/env bash
set -euo pipefail

validation_dir=$(cd -- "$(dirname -- "$0")" && pwd)
stock_apex="$validation_dir/vintf-stock-apex-packages"
mkdir -- "$stock_apex/payload"
for package in "$stock_apex"/apex/*.apex; do
    name=$(basename -- "$package" .apex)
    image="$stock_apex/payload/$name.img"
    unzip -p "$package" apex_payload.img > "$image"
    printf '%s\n' "$name"
    file -- "$image"
    for folder in / /etc /etc/vintf /etc/vintf/manifest; do
        /usr/sbin/debugfs -R "ls -l $folder" "$image" 2>&1
    done
    printf '\n'
done
