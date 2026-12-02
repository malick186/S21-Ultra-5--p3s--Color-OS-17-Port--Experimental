#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project directory}")
kernel=$(realpath -- "${2:?Pass the measured MonsterROM kernel}")
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
qemu="$project/first-boot-audit/qemu-work/package"
gen_cpio=/opt/codex-kernel/p3s-stability13-log-only/out/usr/gen_init_cpio

aarch64-linux-gnu-gcc -O2 -Wall -Wextra -Werror -static "$project/rc7-qemu/probe-ufs.c" -o "$out/init"
cat > "$out/files" <<EOF
dir /dev 0755 0 0
dir /sys 0755 0 0
nod /dev/console 0600 0 0 c 5 1
file /init $out/init 0755 0 0
EOF
"$gen_cpio" -t 0 "$out/files" > "$out/initramfs.cpio"
truncate -s 1048576 "$out/marker.img"
printf 'p3s-qemu-ufs-stage-one' | dd of="$out/marker.img" bs=4096 seek=1 conv=notrunc status=none
export LD_LIBRARY_PATH="$qemu/usr/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$qemu/usr/lib/x86_64-linux-gnu/qemu"
log="$project/rc7-qemu/monster-ufs-probe.log"
sha256sum "$kernel" "$out/marker.img" > "$log"
timeout -k 3s 100s "$qemu/usr/bin/qemu-system-aarch64" -L "$qemu/usr/share/qemu" \
    -machine virt,accel=tcg -cpu neoverse-n1 -smp 1 -m 3072 \
    -nodefaults -display none -monitor none -serial stdio -no-reboot -nic none \
    -device ufs,id=storage -drive "if=none,file=$out/marker.img,format=raw,id=fixture,readonly=on" \
    -device ufs-lu,bus=storage,drive=fixture,lun=0 -kernel "$kernel" -initrd "$out/initramfs.cpio" \
    -append 'console=ttyAMA0 earlycon=pl011,0x09000000 rootfstype=ramfs rdinit=/init loglevel=7 panic=1 initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt' >> "$log" 2>&1
grep -a 'P3S_UFS_PROBE_OK' "$log"
