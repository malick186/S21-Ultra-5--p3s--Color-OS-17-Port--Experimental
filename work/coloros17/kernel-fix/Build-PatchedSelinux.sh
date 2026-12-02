#!/usr/bin/env bash
set -euo pipefail

patch=$(realpath -- "${1:?Pass the p3s SELinux backport patch}")
artifacts=$(realpath -- "${2:?Pass an existing artifact directory}")
target=${3:-objects}
profile=${4:-stock-config}
[[ $target == objects || $target == image ]] || exit 2
[[ $profile == stock-config || $profile == strict-no-ksu ]] || exit 2

baseline=/opt/codex-kernel/p3s-stability13-log-only
clang=/opt/codex-kernel/p3s-v7/toolchain/clang-r596125
[[ $(git -C "$baseline/source" rev-parse HEAD) == 113ce9d986f74e1526981324ec164e4d90930071 ]]
echo "fddd29aedb9eaeb3afd8f679f7d0ffb38ad24d10acd094aa5401b0b0d50023a3  $baseline/out/.config" |
    sha256sum --check --status

if [[ ${P3S_KERNEL_MOUNT_PRIVATE:-} != 1 ]]; then
    exec unshare --mount --propagation private env P3S_KERNEL_MOUNT_PRIVATE=1 bash "$0" "$patch" "$artifacts" "$target" "$profile"
fi

scratch=$(mktemp -d /tmp/p3s-coloros-kernel.XXXXXXXX)
source_dir="$scratch/source"
output_dir="$scratch/out"
cleanup() {
    cd /tmp
    for directory in "$output_dir" "$source_dir"; do
        if mountpoint -q -- "$directory"; then
            umount -- "$directory" || return 1
        fi
    done
    [[ $scratch == /tmp/p3s-coloros-kernel.* ]] || return 1
    rm -rf -- "$scratch"
}
trap cleanup EXIT

mount_copy_on_write() {
    local lower=$1 merged=$2
    mkdir -- "$merged" "$merged.upper" "$merged.work"
    mount -t overlay overlay -o "lowerdir=$lower,upperdir=$merged.upper,workdir=$merged.work" "$merged"
}

mount_copy_on_write "$baseline/source" "$source_dir"
mount_copy_on_write "$baseline/out" "$output_dir"
cd -- "$source_dir"
git apply --check "$patch"
git apply "$patch"

export PATH="$clang/bin:$source_dir/build/bin:$PATH"
export KBUILD_BUILD_USER=unica KBUILD_BUILD_HOST=kernel-builder KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP='Mon Oct 26 19:53:18 UTC 2026'
export PLATFORM_VERSION=12 ANDROID_MAJOR_VERSION=s TARGET_SOC=universal2100

options=(
    -C "$source_dir" -j "${P3S_KERNEL_JOBS:-8}" O="$output_dir"
    CC=clang LD=ld.lld LLVM=1 LLVM_IAS=1 ARCH=arm64 USE_THINLTO_CACHE=0
    CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_ARM32=arm-linux-gnueabi-
)
if [[ $profile == strict-no-ksu ]]; then
    # Keep the SELinux backports and omit the inherited runtime policy mutator.
    scripts/config --file "$output_dir/.config" --disable KSU --disable KSU_NEXT --disable KSU_SUSFS
    make "${options[@]}" olddefconfig 2>&1 | tee "$artifacts/kbuild-config.log"
    grep -qx 'CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y' "$output_dir/.config"
    if grep -Eq '^CONFIG_(KSU|KSU_[[:alnum:]_]+|SUSFS|SUSFS_[[:alnum:]_]+)=(y|m)$' "$output_dir/.config"; then
        echo 'The resolved configuration re-enabled KernelSU or SUSFS.' >&2
        exit 1
    fi
    install -m 0644 -- "$output_dir/.config" "$artifacts/rebuilt-kernel.config"
fi
objects=(
    security/selinux/avc.o security/selinux/hooks.o security/selinux/nlmsgtab.o
    security/selinux/selinuxfs.o security/selinux/ss/services.o
    security/selinux/ss/avtab.o security/selinux/ss/conditional.o
)
make "${options[@]}" "${objects[@]}" 2>&1 | tee "$artifacts/kbuild-selinux.log"
(
    cd -- "$output_dir"
    sha256sum -- "${objects[@]}"
) > "$artifacts/selinux-objects-sha256.txt"

if [[ $target == image ]]; then
    make "${options[@]}" Image 2>&1 | tee "$artifacts/kbuild-image.log"
    install -m 0644 -- "$output_dir/arch/arm64/boot/Image" "$artifacts/Image"
    install -m 0644 -- "$output_dir/Module.symvers" "$artifacts/Module.symvers"
    install -m 0644 -- "$output_dir/System.map" "$artifacts/System.map"
fi
