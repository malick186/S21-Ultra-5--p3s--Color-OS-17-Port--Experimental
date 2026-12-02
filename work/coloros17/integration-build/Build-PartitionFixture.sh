#!/usr/bin/env bash
set -euo pipefail

project=$(realpath -- "${1:?Pass the ColorOS project directory}")
plan=$(realpath -- "${2:?Pass the fixture change plan}")
partition=${3:?Pass system or system_ext}
result=$(realpath -- "${4:?Pass an existing output directory}")
[[ $partition == system || $partition == system_ext ]] || exit 2
donor=$(realpath -- "${5:-"$project/firmware/donor-eu203/core-images/$partition.img"}")

if [[ ${P3S_FIXTURE_PRIVATE:-} != 1 ]]; then
    exec unshare --mount --propagation private env P3S_FIXTURE_PRIVATE=1 bash "$0" "$project" "$plan" "$partition" "$result" "$donor"
fi

erofs=/opt/codex-rom/monsterrom-p3s/source/out/tools/bin
scripts="$project/integration-build"
original=$(mktemp -d /tmp/p3s-fixture-source.XXXXXXXX)
rebuilt=$(mktemp -d /tmp/p3s-fixture-result.XXXXXXXX)
image="$result/$partition.host-fixture.erofs"
staging="$image.in-progress"
cleanup() {
    if mountpoint -q -- "$rebuilt"; then umount -- "$rebuilt"; fi
    if mountpoint -q -- "$original"; then umount -- "$original"; fi
    rmdir -- "$rebuilt" "$original"
    rm -f -- "$staging"
}
trap cleanup EXIT

[[ ! -e $image && ! -e $staging ]]
mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$donor" "$original"
tar --format=pax --acls --xattrs --xattrs-include='*' --numeric-owner --sort=name -C "$original" -cf - . |
    python3 -B "$scripts/Compose-PartitionTar.py" "$project" "$plan" "$partition" |
    "$erofs/mkfs.erofs" --quiet --workers=4 -b4096 -C16384 -zlz4hc --preserve-mtime --tar=f "$staging"
"$erofs/fsck.erofs" --extract "$staging"
mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$staging" "$rebuilt"
python3 -B "$scripts/Verify-PartitionFixture.py" "$project" "$plan" "$partition" "$original" "$rebuilt" "$result/$partition.readback.json"
umount -- "$rebuilt"
mv -n -- "$staging" "$image"
test ! -e "$staging"
sha256sum -- "$image" > "$result/$partition.image-sha256.txt"
