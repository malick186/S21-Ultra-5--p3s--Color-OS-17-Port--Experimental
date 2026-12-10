#!/usr/bin/env bash
set -euo pipefail

here=$(dirname "$(realpath "$0")")
project=$(realpath "$here/../..")
test "$#" -ge 1 && test "$#" -le 2
output=$(realpath "$1")
label=${2:-arm64-net-probe-v2}
[[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]]
log="$output/$label.log"
kernel=/opt/codex-rom/monsterrom-p3s/kernel-source/out/arch/arm64/boot/Image
expected=fda0d228f943cb38aaba1c488338a8a82d21b60aea80232310663dd3a292f964
printf '%s  %s\n' "$expected" "$kernel" | sha256sum -c --status

temp=$(mktemp -d)
trap 'rm -f -- "$temp/init" "$temp/reader" "$temp/files"; rmdir -- "$temp"' EXIT
aarch64-linux-gnu-gcc -O2 -Wall -Wextra -Werror -static \
    -o "$temp/init" "$here/isolated-rc9-net-probe.c"
aarch64-linux-gnu-gcc -O2 -Wall -Wextra -Werror -static \
    -o "$temp/reader" "$here/read-tc-ownership.c"
{
    printf '%s\n' 'dir /dev 0755 0 0' 'nod /dev/console 0600 0 0 c 5 1' \
        'nod /dev/null 0666 0 0 c 1 3' 'dir /proc 0755 0 0' 'dir /sys 0755 0 0' \
        'dir /probe 0755 0 0' 'dir /probe/lib 0755 0 0' 'dir /system 0755 0 0' 'dir /system/etc 0755 0 0'
    printf 'file /init %s 0755 0 0\n' "$temp/init"
    printf 'file /probe/read-tc-ownership %s 0755 0 0\n' "$temp/reader"
    printf 'file /probe/linker64 %s 0755 0 0\nfile /probe/tc %s 0755 0 0\nfile /probe/ip6tables %s 0755 0 0\n' \
        "$output/linker64" "$output/rc9-tc" "$output/rc9-xtables"
    for library in "$output"/rc9-libs/*.so; do
        printf 'file /probe/lib/%s %s 0644 0 0\n' "$(basename "$library")" "$library"
    done
} >"$temp/files"
/opt/codex-kernel/p3s-stability13-log-only/out/usr/gen_init_cpio -t 0 "$temp/files" |
    gzip -n >"$output/arm64-net-probe-ramdisk.gz"
qemu="$project/first-boot-audit/qemu-work/package/usr"
export LD_LIBRARY_PATH="$qemu/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$qemu/lib/x86_64-linux-gnu/qemu"
cmdline='console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init dummy.numdummies=2 loglevel=5 panic=1'
cmdline+=' initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt'
timeout -k 2 75 "$qemu/bin/qemu-system-aarch64" -L "$qemu/share/qemu" \
    -machine virt,accel=tcg -cpu neoverse-n1 -smp 1 -m 1024 -nodefaults \
    -display none -monitor none -serial stdio -no-reboot -nic none \
    -kernel "$kernel" -initrd "$output/arm64-net-probe-ramdisk.gz" -append "$cmdline" \
    >"$log" 2>&1 || true
tail -32 "$log"
grep -q '^EPDG_ARM64_PROBE PASS' "$log"
