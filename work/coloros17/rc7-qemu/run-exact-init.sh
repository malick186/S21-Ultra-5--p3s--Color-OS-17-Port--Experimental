#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project directory}")
images=$(realpath -- "${2:?Pass the RC6 vendor and ODM staging directory}")
out=$(realpath -- "${3:?Pass the dedicated WSL scratch directory}")
qemu_package="$project/first-boot-audit/qemu-work/package"
gen_cpio=/opt/codex-kernel/p3s-stability13-log-only/out/usr/gen_init_cpio
kernel=${RC7_KERNEL_IMAGE:-"$project/release-signing/rc5-boot-delivery/aosp-unpacked/kernel"}
system=${RC7_SYSTEM_IMAGE:-"$project/runtime-fix/owner-system/system.host-fixture.erofs"}
system_ext="$project/runtime-fix/owner-system/system_ext.host-fixture.erofs"
product="$project/firmware/donor-eu203/core-images/product.img"
vendor=${RC7_VENDOR_IMAGE:-"$images/vendor/vendor.img"}
odm=${RC7_ODM_IMAGE:-"$images/odm/odm.img"}
v4="$project/policy-release/compiler/strict-precise-v4/compiler-check-only.policy"
ramdisk="$out/exact-init-compact.cpio"
cpus=${RC7_QEMU_CPUS:-1}
[[ "$cpus" =~ ^[1-8]$ ]] || { echo 'Set RC7_QEMU_CPUS to a value from 1 to 8' >&2; exit 2; }
storage=()
donor_partitions=()
donor_images=()
vendor_mode=subset
if [[ ${RC7_UFS_VENDOR:-0} == 1 ]]; then
    vendor_mode=ufs
    ramdisk="$out/exact-init-ufs.cpio"
    storage=(-device ufs,id=storage -drive "if=none,file=$vendor,format=raw,id=vendor,readonly=on"
             -device ufs-lu,bus=storage,drive=vendor,lun=0)
fi
donor_enabled=0
if [[ -n ${RC7_DONOR_OVERLAYS:-} ]]; then
    [[ "$vendor_mode" == ufs ]] || { echo 'Donor overlays require RC7_UFS_VENDOR=1' >&2; exit 2; }
    donor_enabled=1
    donor_dir=$(realpath -- "$RC7_DONOR_OVERLAYS")
    system_ext="$donor_dir/system_ext.img"
    ramdisk="$out/exact-init-donor-overlays.cpio"
    donor_partitions=(my_manifest my_engineering my_carrier my_heytap my_bigball my_region my_product my_stock)
    for index in "${!donor_partitions[@]}"; do
        partition=${donor_partitions[index]}
        image="$donor_dir/$partition.img"
        [[ -s "$image" ]] || { printf 'Missing donor image %s\n' "$image" >&2; exit 2; }
        donor_images+=("$image")
        storage+=(-drive "if=none,file=$image,format=raw,id=$partition,readonly=on"
                  -device "ufs-lu,bus=storage,drive=$partition,lun=$((index + 1))")
    done
fi

monster=0
if [[ -n ${RC7_MONSTER_IMAGES:-} ]]; then
    [[ "$donor_enabled" == 0 && "$vendor_mode" == subset ]] || { echo 'MonsterROM control uses its own UFS layout' >&2; exit 2; }
    monster=1
    vendor_mode=monster-ufs
    monster_dir=$(realpath -- "$RC7_MONSTER_IMAGES")
    ramdisk="$out/monster-control.cpio"
    storage=(-device ufs,id=storage)
    partitions=(system vendor product odm my_manifest my_engineering)
    for index in "${!partitions[@]}"; do
        partition=${partitions[index]}
        image="$monster_dir/$partition.img"
        [[ -s "$image" ]] || { printf 'Missing MonsterROM image %s\n' "$image" >&2; exit 2; }
        donor_images+=("$image")
        storage+=(-drive "if=none,file=$image,format=raw,id=$partition,readonly=on"
                  -device "ufs-lu,bus=storage,drive=$partition,lun=$index")
    done
fi

logcat_config=
sdk_contexts=
skip_product_overlays=${RC7_SKIP_PRODUCT_OVERLAYS:-0}
observe_product_overlays=${RC7_OBSERVE_PRODUCT_OVERLAYS:-0}
if [[ "$observe_product_overlays" == 1 ]]; then
    [[ "$donor_enabled" == 1 && ${RC7_NATIVE_POLICY_SETUP:-0} == 1 ]] || {
        echo 'Product overlay observation requires donor images and native policy setup' >&2
        exit 2
    }
    skip_product_overlays=1
fi
if [[ ${RC7_LABEL_SDK_FULL:-0} == 1 ]]; then
    [[ "$monster" == 0 ]] || { echo 'The SDK-full label trial uses the ColorOS fixture' >&2; exit 2; }
    ramdisk="${ramdisk%.cpio}-sdk-full.cpio"
    sdk_contexts="$out/sdk-full-property-contexts"
    /opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs --cat \
        --path=/system/etc/selinux/plat_property_contexts "$system" | \
        python3 -B "$project/rc7-qemu/label-sdk-full.py" > "$sdk_contexts"
fi
if [[ -n ${RC7_LMKD_OVERRIDE:-} ]]; then
    ramdisk="${ramdisk%.cpio}-lmkd.cpio"
fi
if [[ -n ${RC7_LIBLOG_OVERRIDE:-} ]]; then
    ramdisk="${ramdisk%.cpio}-liblog.cpio"
fi
if [[ -n ${RC7_RUNTIME_OVERRIDE:-} ]]; then
    ramdisk="${ramdisk%.cpio}-runtime.cpio"
fi
if [[ ${RC7_CAPTURE_LOGCAT:-0} == 1 ]]; then
    ramdisk="${ramdisk%.cpio}-logcat.cpio"
    logcat_config="$out/logcat-init.rc"
    /opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs --cat --path=/system/etc/init/logd.rc "$system" > "$logcat_config"
    cat >> "$logcat_config" <<'EOF'

# Only the PC-side QEMU fixture imports this service.
service p3s_guest_logcat /system/bin/logcat -b all -v threadtime -s lmkd:* libc:* DEBUG:*
    disabled
    oneshot
    user root
    group root log
    console

on init
    start p3s_guest_logcat
EOF
fi

if [[ ! -f "$ramdisk" || "$project/rc7-qemu/exact-init-entry.c" -nt "$ramdisk" || "$0" -nt "$ramdisk" ||
      ( -n "$sdk_contexts" && "$project/rc7-qemu/label-sdk-full.py" -nt "$ramdisk" ) ]]; then
    aarch64-linux-gnu-gcc -O2 -Wall -Wextra -Werror -static \
        "$project/rc7-qemu/exact-init-entry.c" -o "$out/exact-init-entry"
    if [[ "$vendor_mode" == subset ]]; then
        python3 -B "$project/rc7-qemu/build-vendor-fixture.py" "$vendor" \
            "$out/vendor-fixture.tar" "$project/rc7-qemu/vendor-fixture-receipt.json"
        mkfs.erofs -T0 --quiet --tar=f "$out/vendor-fixture.erofs" "$out/vendor-fixture.tar"
    fi
    python3 - "$out/fixture-device.tar" "${RC7_INIT_OVERRIDE:-}" "$logcat_config" "${RC7_LMKD_OVERRIDE:-}" \
        "${RC7_LIBLOG_OVERRIDE:-}" "${RC7_RUNTIME_OVERRIDE:-}" "$sdk_contexts" <<'PY'
from pathlib import Path
import sys
import tarfile

nodes = {'null': (1, 3, 'null', 0o666), 'zero': (1, 5, 'zero', 0o666),
         'kmsg': (1, 11, 'kmsg', 0o600), 'random': (1, 8, 'random', 0o666),
         'urandom': (1, 9, 'random', 0o666), 'console': (5, 1, 'console', 0o600)}
with tarfile.open(Path(sys.argv[1]), 'w', format=tarfile.PAX_FORMAT) as archive:
    for name, (major, minor, type_name, mode) in nodes.items():
        node = tarfile.TarInfo(name)
        node.type = tarfile.CHRTYPE
        node.devmajor, node.devminor, node.mode = major, minor, mode
        node.pax_headers = {'SCHILY.xattr.security.selinux': f'u:object_r:{type_name}_device:s0\0'}
        archive.addfile(node)
    replacements = [(sys.argv[2], 'candidate-init', 2000, 0o755, 'init_exec'),
                    (sys.argv[3], 'logcat-init.rc', 0, 0o644, 'system_file'),
                    (sys.argv[4], 'candidate-lmkd', 2000, 0o755, 'lmkd_exec'),
                    (sys.argv[5], 'candidate-liblog.so', 0, 0o644, 'system_lib_file'),
                    (sys.argv[6], 'candidate-runtime.apex', 0, 0o644, 'system_file'),
                    (sys.argv[7], 'sdk-full-property-contexts', 0, 0o644, 'property_contexts_file')]
    for source, name, gid, mode, context in replacements:
        if source:
            path = Path(source)
            entry = tarfile.TarInfo(name)
            entry.uid, entry.gid, entry.mode = 0, gid, mode
            entry.size = path.stat().st_size
            entry.pax_headers = {'SCHILY.xattr.security.selinux': f'u:object_r:{context}:s0\0'}
            with path.open('rb') as stream:
                archive.addfile(entry, stream)
PY
    mkfs.erofs -T0 --quiet --tar=f "$out/fixture-device.erofs" "$out/fixture-device.tar"
    : > "$out/empty"
    cat > "$out/files" <<EOF
dir /proc 0555 0 0
dir /sys 0555 0 0
dir /dev 0755 0 0
dir /system_root 0755 0 0
dir /system 0755 0 0
dir /system_ext 0755 0 0
dir /product 0755 0 0
dir /vendor 0755 0 0
dir /odm 0755 0 0
dir /fixture 0755 0 0
dir /images 0700 0 0
dir /mnt 0755 0 0
dir /metadata 0770 1000 1000
dir /data 0771 1000 1000
dir /apex 0755 0 0
dir /bootstrap-apex 0755 0 0
dir /second_stage_resources 0755 0 0
dir /linkerconfig 0755 0 0
dir /debug_ramdisk 0755 0 0
dir /config 0755 0 0
nod /dev/console 0600 0 0 c 5 1
slink /bin system/bin 0777 0 0
slink /etc /system/etc 0777 0 0
file /init.environ.rc $out/empty 0644 0 0
file /init $out/exact-init-entry 0755 0 0
file /images/dev.erofs $out/fixture-device.erofs 0400 0 0
EOF
    if (( monster )); then
        printf 'dir /my_manifest 0755 0 0\ndir /my_engineering 0755 0 0\n' >> "$out/files"
    else
        cat >> "$out/files" <<EOF
file /images/system.img $system 0400 0 0
file /images/system_ext.img $system_ext 0400 0 0
file /images/product.img $product 0400 0 0
file /images/odm.img $odm 0400 0 0
file /images/v4.policy $v4 0400 0 0
EOF
    fi
    if [[ "$vendor_mode" == subset ]]; then
        printf 'file /images/vendor.erofs %s/vendor-fixture.erofs 0400 0 0\n' "$out" >> "$out/files"
    fi
    if (( donor_enabled )); then
        printf 'dir /%s 0755 0 0\n' "${donor_partitions[@]}" >> "$out/files"
    fi
    "$gen_cpio" -t 0 "$out/files" > "$ramdisk.partial"
    if (( $(stat -c%s -- "$ramdisk.partial") > 2147479552 )); then
        echo 'QEMU 8.2 cannot load this much initramfs data in a single read' >&2
        exit 1
    fi
    mv -- "$ramdisk.partial" "$ramdisk"
fi

export LD_LIBRARY_PATH="$qemu_package/usr/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$qemu_package/usr/lib/x86_64-linux-gnu/qemu"
runner=()
if [[ ${RC7_CAPTURE_ABORT:-0} == 1 ]]; then
    runner=(python3 -B "$project/rc7-qemu/capture-guest-abort.py" "${RC7_ABORT_SCRATCH:-/dev/shm}")
fi
for policy in ${RC7_POLICIES:-v4 v5}; do
    [[ "$policy" == v4 || "$policy" == v5 ]] || exit 2
    name=${RC7_QEMU_TAG:-exact-init}
    [[ "$name" =~ ^[a-z0-9-]+$ ]] || exit 2
    log="$project/rc7-qemu/$name-$policy.log"
    {
        printf 'Pre-mounted Android filesystem and actual init comparison (%s) in a generic ARM64 guest with %s CPUs\n' "$policy" "$cpus"
        printf 'Vendor source mode: %s\n' "$vendor_mode"
        if (( monster )); then sha256sum "$kernel" "${donor_images[@]}"
        else sha256sum "$kernel" "$system" "$system_ext" "$product" "$vendor" "$odm" "$v4" "${donor_images[@]}"; fi
        if [[ "$vendor_mode" == subset ]]; then sha256sum "$out/vendor-fixture.erofs"; fi
        if [[ -n "$logcat_config" ]]; then sha256sum "$logcat_config"; fi
        if [[ -n "$sdk_contexts" ]]; then sha256sum "$sdk_contexts"; fi
        if [[ -n ${RC7_INIT_OVERRIDE:-} ]]; then sha256sum "$RC7_INIT_OVERRIDE"; fi
        if [[ -n ${RC7_LMKD_OVERRIDE:-} ]]; then sha256sum "$RC7_LMKD_OVERRIDE"; fi
        if [[ -n ${RC7_LIBLOG_OVERRIDE:-} ]]; then sha256sum "$RC7_LIBLOG_OVERRIDE"; fi
        if [[ -n ${RC7_RUNTIME_OVERRIDE:-} ]]; then sha256sum "$RC7_RUNTIME_OVERRIDE"; fi
    } > "$log"
    rc=0
    timeout -k 3s "${RC7_QEMU_TIMEOUT:-105}s" "${runner[@]}" "$qemu_package/usr/bin/qemu-system-aarch64" \
        -L "$qemu_package/usr/share/qemu" -machine virt,accel=tcg -cpu neoverse-n1 -smp "$cpus" -m 5120 \
        -nodefaults -display none -monitor none -serial stdio -no-reboot -nic none \
        "${storage[@]}" -kernel "$kernel" -initrd "$ramdisk" \
        -append "console=ttyAMA0 earlycon=pl011,0x09000000 rootfstype=ramfs rdinit=/init loglevel=7 panic=1 initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt p3s_fixture_native_policy=${RC7_NATIVE_POLICY_SETUP:-0} p3s_fixture_monster=$monster p3s_fixture_full_vendor=${RC7_UFS_VENDOR:-0} p3s_fixture_donor_overlays=$donor_enabled p3s_fixture_skip_product_overlays=$skip_product_overlays p3s_fixture_observe_product_overlays=$observe_product_overlays p3s_fixture_policy=$policy androidboot.init_fatal_reboot_target=recovery androidboot.hardware=exynos2100 androidboot.force_normal_boot=1 androidboot.verifiedbootstate=orange androidboot.vbmeta.device_state=unlocked androidboot.veritymode=disabled" >> "$log" 2>&1 || rc=$?
    printf '\nQEMU_EXIT=%s\n' "$rc" >> "$log"
    grep -aE 'RC7_FIXTURE|GUEST_(TRACE|RAM_ABORT|RAM_LOG)|init second stage|Failed to initialize property|apexd-bootstrap.*(Activated|exited)|Restarting system|QEMU_EXIT' "$log" || true
    if [[ "$observe_product_overlays" == 1 ]]; then
        # Android init can report the observer's status after policy loads, even if
        # the inherited console no longer accepts writes from the observer.
        observer_pid=$(sed -nE 's/^RC7_FIXTURE_OVERLAYS observer_pid=([0-9]+)\r?$/\1/p' "$log")
        if [[ ! "$observer_pid" =~ ^[0-9]+$ ]] ||
           ! grep -aE "Untracked process \\(pid: ${observer_pid} .*exited with status 0([[:space:]]|$)" "$log"; then
            echo 'Product overlay observer did not verify all six read-only mounts' >&2
            exit 1
        fi
        echo 'All six read-only second-stage Product overlay mounts verified'
    fi
done
