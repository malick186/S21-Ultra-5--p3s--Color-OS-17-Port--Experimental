#!/usr/bin/env bash
set -euo pipefail

donor=${1:?Pass the donor directory}
mkfs=${2:?Pass the mkfs.erofs executable}
scratch=$(mktemp -d)
trap 'umount "$scratch/rebuilt" "$scratch/merged" "$scratch/my_product" "$scratch/product" 2>/dev/null || true; rmdir "$scratch"/{rebuilt,merged,my_product,product}; rm -f "$scratch/probe.img"; rmdir "$scratch"' EXIT
mkdir "$scratch"/{rebuilt,merged,my_product,product}
mount -t erofs -o loop,ro,nosuid,nodev,noexec "$donor/core-images/product.img" "$scratch/product"
mount -t erofs -o loop,ro,nosuid,nodev,noexec "$donor/aux-images/my_product.img" "$scratch/my_product"
mount -t overlay overlay -o "ro,userxattr,redirect_dir=nofollow,lowerdir=$scratch/my_product/product_overlay/etc/permissions:$scratch/product/etc/permissions" "$scratch/merged"
tar --format=pax --numeric-owner --xattrs --xattrs-include='*' --acls --selinux -C "$scratch/merged" -cf - . |
    "$mkfs" --quiet --tar=f --preserve-mtime -zlz4hc -C16384 "$scratch/probe.img"
mount -t erofs -o loop,ro,nosuid,nodev,noexec "$scratch/probe.img" "$scratch/rebuilt"
python3 - "$scratch/merged" "$scratch/rebuilt" <<'PY'
import os
from pathlib import Path
import sys

def compare(directory):
    return {
        file.name: (
            os.lstat(file).st_mode,
            os.lstat(file).st_uid,
            os.lstat(file).st_gid,
            os.lstat(file).st_mtime_ns,
            {name: os.getxattr(file, name, follow_symlinks=False)
             for name in os.listxattr(file, follow_symlinks=False)},
            file.read_bytes() if file.is_file() else None,
        )
        for file in [directory, *sorted(directory.iterdir())]
    }

before = compare(Path(sys.argv[1]))
after = compare(Path(sys.argv[2]))
before["."] = before.pop("merged")
after["."] = after.pop("rebuilt")
for name, metadata in before.items():
    if after.get(name) != metadata:
        observed = after[name]
        print(f"{name}: mode/owner/time/xattrs/data-size")
        print(f"expected {metadata[:5]} {len(metadata[5] or b'')}")
        print(f"observed {observed[:5]} {len(observed[5] or b'')}")
        raise SystemExit(1)
if before.keys() != after.keys():
    raise SystemExit("Names differ")
summary = {name: sorted(metadata[4]) for name, metadata in before.items()}
print(f"{len(before)} paths verified: {summary}")
PY
