"""Cross-check the exact donor's first-stage mounts and OverlayFS source paths."""

import json
import re
import subprocess
from pathlib import Path, PurePosixPath


SOURCE_DIRECTORY = Path(__file__).resolve().parent
PROJECT_DIRECTORY = SOURCE_DIRECTORY.parent
DONOR_DIRECTORY = PROJECT_DIRECTORY / "firmware" / "donor-eu203"
EROFS_TOOL = PROJECT_DIRECTORY / "tools" / "erofs-tools-1.9.4" / "dump.erofs.exe"
DIRECTORY_ENTRY = re.compile(r"^\s+\d+\s+\d+\s+(.+)$", re.MULTILINE)


def confirmed_missing(image, relative):
    for parent in relative.parents:
        process = subprocess.run([str(EROFS_TOOL), "--ls", f"--path={parent}", image.as_posix()],
                                 capture_output=True, text=True, errors="replace", timeout=30)
        if process.returncode == 0 and "FILENAME" in process.stdout:
            child = relative.relative_to(parent).parts[0]
            return child not in DIRECTORY_ENTRY.findall(process.stdout)
    return False


def inspect_directory(path, images, dynamic):
    parts = PurePosixPath(path).parts
    if len(parts) < 2 or parts[0] != "/" or ".." in parts:
        raise ValueError(f"Unexpected overlay source {path}")
    partition = parts[1]
    result = {"source": path}
    if partition not in dynamic:
        result["status"] = "absent_from_donor_dynamic_group"
        return result
    image = images.get(partition)
    if not image:
        result["status"] = "donor_image_not_staged"
        return result

    relative = PurePosixPath("/", *parts[2:])
    process = subprocess.run([str(EROFS_TOOL), f"--path={relative}", image.as_posix()], capture_output=True,
                             text=True, errors="replace", timeout=30)
    if process.returncode == 0 and any("directory" in line for line in process.stdout.splitlines()
                                       if line.startswith("Size:")):
        result["status"] = "verified_donor_directory"
    elif confirmed_missing(image, relative):
        result["status"] = "absent_from_verified_donor_filesystem"
    else:
        result["status"] = "donor_directory_unconfirmed"
    return result


def inspect_superblock(image):
    process = subprocess.run([str(EROFS_TOOL), "-s", image.as_posix()], capture_output=True,
                             text=True, errors="replace", timeout=30, check=True)
    fields = dict(tuple(part.strip() for part in line.split(":", 1)) for line in process.stdout.splitlines()
                  if ":" in line)
    if fields["Filesystem magic number"] != "0xE0F5E1E2":
        raise ValueError(f"{image.name} has no EROFS superblock")
    return {
        "partition": image.stem,
        "block_size": int(fields["Filesystem blocksize"]),
        "compression_algorithms": fields["Filesystem compr_algs"].split(),
        "compatible_features": fields["Filesystem compatible features"].split(),
        "incompatible_features": fields["Filesystem incompatible features"].split(),
        "erofs_tools_reported_minimum_upstream_kernel": fields.get("Required upstream Linux kernel version"),
    }


def main():
    groups = json.loads((DONOR_DIRECTORY / "aux-dynamic-groups.json").read_text(encoding="utf-8"))
    dynamic = {name for group in groups["groups"] for name in group["partitions"]}
    images = {}
    for directory in (DONOR_DIRECTORY / "core-images", DONOR_DIRECTORY / "aux-images"):
        for path in directory.glob("*.img"):
            if path.stem in images:
                raise ValueError(f"Duplicate staged donor image {path.stem}")
            images[path.stem] = path

    fstab = DONOR_DIRECTORY / "vendor-fstab-references" / "fstab.qcom"
    mounts = []
    overlays = []
    checked = {}
    for line in fstab.read_text(encoding="utf-8").splitlines():
        entry = line.split("#", 1)[0].split()
        if len(entry) < 5:
            continue
        source, mount, filesystem, options, fs_mgr_flags = entry[:5]
        if (source.startswith("my_") or source == "system_ext") and filesystem == "erofs":
            mounts.append({"source": source, "mount": mount, "present_in_dynamic_group": source in dynamic,
                           "filesystem": filesystem, "fs_mgr_flags": fs_mgr_flags.split(",")})
        elif filesystem == "overlay":
            lower = next((option[len("lowerdir="):] for option in options.split(",") if option.startswith("lowerdir=")), "")
            paths = lower.split(":")
            if not any(path.startswith("/my_") for path in paths):
                continue
            for path in (*paths, mount):
                if path not in checked:
                    checked[path] = inspect_directory(path, images, dynamic)
            overlays.append({"mount": mount, "fs_mgr_flags": fs_mgr_flags.split(","),
                             "target_status": checked[mount]["status"],
                             "ordered_lowerdirs": [checked[path] for path in paths]})

    report = {"version": groups["version"], "first_stage_mounts": mounts, "overlays": overlays,
              "erofs_superblocks": [inspect_superblock(image) for _, image in sorted(images.items())],
              "scope": "Original donor fstab and verified donor filesystem paths; no Samsung runtime mount test"}
    destination = DONOR_DIRECTORY / "aux-mount-compatibility.json"
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Found {len(mounts)} donor first-stage mounts and {len(overlays)} dependent OverlayFS rows.")
    print(f"Checked {len(checked)} unique overlay sources and targets across the staged donor images.")


if __name__ == "__main__":
    main()
