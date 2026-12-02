#!/usr/bin/env bash
# Private host mounts only. The optional output is an unsigned, test-only product EROFS image.
set -euo pipefail

if [[ ${1:-} != --private-mount-namespace ]]; then
    exec unshare --mount --propagation private bash "$0" --private-mount-namespace "$@"
fi
shift
donor=${1:?Pass the verified donor directory}
mkfs=${2:?Pass the mkfs.erofs executable}
report=${3:?Pass the local evidence directory}
output=${4:-}
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d)
original="$scratch/original"
canonical="$scratch/canonical"
legacy="$scratch/legacy"
rebuilt="$scratch/rebuilt"
mounted=()
partitions=(system system_ext product my_product my_stock my_region my_carrier my_heytap my_bigball my_engineering my_manifest)
cleanup() {
    for (( index=${#mounted[@]} - 1; index >= 0; --index )); do
        umount -- "${mounted[index]}"
    done
    for partition in "${partitions[@]}"; do
        rmdir -- "$original/$partition"
    done
    rmdir -- "$original" "$canonical" "$legacy" "$rebuilt" "$scratch"
}
trap cleanup EXIT
mkdir -p -- "$report" "$canonical" "$legacy" "$rebuilt"
mkdir -- "$original"
for partition in "${partitions[@]}"; do
    mkdir -- "$original/$partition"
    image="$donor/core-images/$partition.img"
    if [[ $partition == my_* ]]; then
        image="$donor/aux-images/$partition.img"
    fi
    mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$image" "$original/$partition"
    mounted+=("$original/$partition")
done
mount --bind -- "$original/product" "$canonical"
mounted+=("$canonical")
mount --bind -- "$original/product" "$legacy"
mounted+=("$legacy")
python3 "$script_dir/inspect-merge.py" plan "$donor/vendor-fstab-references/fstab.qcom" "$original" \
    "$report/overlay-source-audit.json" > "$report/effective-overlays.tsv"
while IFS=$'\t' read -r target paths overlay_metadata; do
    [[ $target == /product/* ]]
    links=()
    IFS=: read -ra sources <<< "$paths"
    for original_path in "${sources[@]}"; do
        links+=("$original$original_path")
    done
    lowerdir=$(IFS=:; printf '%s' "${links[*]}")
    target_path=${target#/product}
    common="ro,nosuid,nodev,noexec,redirect_dir=nofollow,lowerdir=$lowerdir"
    mount -t overlay overlay -o "userxattr,$common" "$canonical$target_path"
    mounted+=("$canonical$target_path")
    if (( overlay_metadata != 0 )); then
        printf 'Overlay private xattrs or whiteout devices at %s. The legacy option omission is unsafe.\n' "$target" >&2
        exit 1
    fi
    mount -t overlay overlay -o "$common" "$legacy$target_path"
    mounted+=("$legacy$target_path")
done < "$report/effective-overlays.tsv"

python3 "$script_dir/inspect-merge.py" compare "$canonical" "$legacy" --same-source \
    > "$report/with-without-userxattr.json"
cat -- "$report/with-without-userxattr.json"

if [[ -n $output ]]; then
    [[ ! -e $output ]] || { printf 'Output already exists: %s\n' "$output" >&2; exit 1; }
    tar --format=pax --numeric-owner --xattrs --xattrs-include='*' --acls --selinux -C "$canonical" -cf - . |
        "$mkfs" --quiet --tar=f --preserve-mtime -zlz4hc -C16384 --workers=4 "$output"
    mount -t erofs -o loop,ro,nosuid,nodev,noexec -- "$output" "$rebuilt"
    mounted+=("$rebuilt")
    python3 "$script_dir/inspect-merge.py" compare "$canonical" "$rebuilt" --hash \
        > "$report/rebuilt-product-verification.json"
    cat -- "$report/rebuilt-product-verification.json"
    stat --printf='Rebuilt product raw image bytes: %s\n' "$output"
fi
