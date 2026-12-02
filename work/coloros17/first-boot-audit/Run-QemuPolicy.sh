#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project root}")
lane=${2:?Pass rc3 or rc4}
audit="$project/first-boot-audit"
work="$audit/qemu-work"
qemu="$work/package/usr/bin/qemu-system-aarch64"
cpu=${P3S_QEMU_CPU:-neoverse-n1}
cpus=${P3S_QEMU_VCPUS:-1}
machine=${P3S_QEMU_MACHINE:-virt,accel=tcg}
extra=${P3S_QEMU_EXTRA_CMDLINE:-}
tag=${P3S_QEMU_TEST_TAG:-$cpus-cpu}
limit=${P3S_QEMU_TIMEOUT:-40}
policy=${P3S_QEMU_POLICY:-"$project/policy-release/compiler/strict-precise-v4/compiler-check-only.policy"}
policy_sha=${P3S_QEMU_POLICY_SHA256:-2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85}
property_labels=${P3S_QEMU_PROPERTY_LABELS:-}
case "$lane" in
    rc3) image="$audit/rc3-official-unpack/boot/kernel" ;;
    rc4) image="$project/kernel-fix/rc4-no-ksu/Image" ;;
    *) exit 2 ;;
esac
printf '%s  %s\n' "$policy_sha" "$policy" | sha256sum --check --status
if [[ -n ${P3S_QEMU_KERNEL:-} ]]; then
    image=$P3S_QEMU_KERNEL
    printf '%s  %s\n' "${P3S_QEMU_KERNEL_SHA256:?Supply the measured kernel SHA-256}" "$image" | sha256sum --check --status
elif [[ $lane == rc3 ]]; then
    printf '990c62d2914db89808da0c87bb95ea4fa643424bc851198d07a25dd3551d5296  %s\n' "$image" | sha256sum --check --status
fi

case "$cpus" in 1|2) ;; *) exit 2 ;; esac
[[ $tag =~ ^[a-z0-9-]+$ ]] || exit 2
[[ $limit =~ ^[1-9][0-9]{0,2}$ ]] || exit 2
probe="$work/$lane-$tag-probe-init"
ramdisk="$work/$lane-$tag-probe.cpio.gz"
compile_flags=()
if [[ -n $property_labels ]]; then
    header="$work/$lane-$tag-property-types.h"
    python3 - "$property_labels" "$header" <<'PY'
from pathlib import Path
import re
import sys

labels = Path(sys.argv[1]).read_text().splitlines()
if not labels or len(set(labels)) != len(labels) or any(not re.fullmatch(r"[a-z][a-z0-9_]*", x) for x in labels):
    raise ValueError("Expected a line-delimited list of unique property labels")
Path(sys.argv[2]).write_text("static const char *const property_test_types[] = {\n" +
                            "".join(f'    "{x}",\n' for x in labels) + "};\n")
PY
    compile_flags=(-DP3S_PROPERTY_TEST -include "$header")
fi
aarch64-linux-gnu-gcc -O2 -Wall -Wextra -Werror -static "${compile_flags[@]}" "$audit/qemu-policy-init.c" -o "$probe"
system_tar="$work/$lane-$tag-system.tar"
system_image="$work/$lane-$tag-system.erofs"
python3 - "$probe" "$system_tar" <<'PY'
from pathlib import Path
import io
import sys
import tarfile

probe = Path(sys.argv[1]).read_bytes()
def labeled(name, type_name):
    entry = tarfile.TarInfo(name)
    entry.pax_headers = {"SCHILY.xattr.security.selinux": f"u:object_r:{type_name}:s0\0"}
    return entry


with tarfile.open(sys.argv[2], 'w', format=tarfile.PAX_FORMAT) as archive:
    for name in ('.', 'bin'):
        directory = labeled(name, 'system_file')
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        archive.addfile(directory)
    program = labeled('bin/init', 'init_exec')
    program.mode = 0o755
    program.size = len(probe)
    archive.addfile(program, io.BytesIO(probe))
    log = labeled('probe-kmsg', 'kmsg_device')
    log.type = tarfile.CHRTYPE
    log.mode = 0o600
    log.devmajor, log.devminor = 1, 11
    archive.addfile(log)
PY
mkfs.erofs -T0 --quiet --tar=f "$system_image" "$system_tar"
for file in /bin/init /probe-kmsg; do
    dump.erofs --path="$file" "$system_image" | grep -Eq 'Xattr size: [1-9]'
done
cat > "$work/$lane-$tag-probe.files" <<EOF
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/loop0 0600 0 0 b 7 0
dir /sys 0755 0 0
dir /proc 0755 0 0
dir /system 0755 0 0
file /init $probe 0755 0 0
file /probe-system.erofs $system_image 0400 0 0
file /sepolicy $policy 0400 0 0
EOF
/opt/codex-kernel/p3s-stability13-log-only/out/usr/gen_init_cpio -t 0 "$work/$lane-$tag-probe.files" | gzip -n > "$ramdisk"

export LD_LIBRARY_PATH="$work/package/usr/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$work/package/usr/lib/x86_64-linux-gnu/qemu"
log="$audit/$lane-qemu-policy-$tag.log"
{
    printf 'Host-only ARM64 %s probe for %s on %s with %s vCPU(s); extra cmdline: %s\n' "$machine" "$lane" "$cpu" "$cpus" "$extra"
    sha256sum "$image" "$policy" "$ramdisk"
} > "$log"
set +e
timeout -k 3s "${limit}s" "$qemu" -L "$work/package/usr/share/qemu" \
    -machine "$machine" -cpu "$cpu" -smp "$cpus" -m 1024 -nodefaults \
    -display none -monitor none -serial stdio -no-reboot -nic none \
    -kernel "$image" -initrd "$ramdisk" \
    -append "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init loglevel=7 panic=1 $extra" >> "$log" 2>&1
result=$?
set -e
printf 'QEMU_EXIT=%s\n' "$result" >> "$log"
grep -E 'P3S_QEMU|P3S_PROPERTY|Kernel panic|soft lockup|QEMU_EXIT' "$log" || true
if [[ -n $property_labels ]]; then
    grep -Eq "Restarting system with command 'P3S_QEMU_PROPERTY_TEST_PASS'" "$log"
else
    grep -Eq "Restarting system with command 'P3S_QEMU_SECOND_STAGE_PASS'" "$log"
fi
