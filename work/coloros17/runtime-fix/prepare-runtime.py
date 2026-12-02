#!/usr/bin/env python3
"""Prepare and compare an offline multilib ColorOS runtime APEX payload."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess


FS_ENTRY = re.compile(
    r"^Extract: type=(\w+)\s+dataLayout=\S+\s+fsConfig=\[(\S+) (\d+) (\d+) (\d+)\] "
    r"seLabel=\[(u:[^\]]+)\]$"
)
ARM32_ENTRIES = {
    "bin/linker": "regular",
    "lib": "directory",
    "lib/bionic": "directory",
    "lib/bionic/libc.so": "regular",
    "lib/bionic/libdl.so": "regular",
    "lib/bionic/libdl_android.so": "regular",
    "lib/bionic/libm.so": "regular",
}
INODE_TYPE = {"regular": "FILE", "directory": "DIR"}


def run(arguments, *, cwd=None):
    return subprocess.run(arguments, check=True, capture_output=True, text=True, cwd=cwd).stdout


def erofs_metadata(listing):
    entries = {}
    for line in listing.splitlines():
        match = FS_ENTRY.fullmatch(line)
        if match:
            kind, remote_path, owner, group, permissions, label = match.groups()
            relative = remote_path.removeprefix("/")
            entries[relative] = (kind, int(owner), int(group), permissions, label)
    if entries.get("") is None or not all(entry in entries for entry in ("bin/linker64", "lib64/bionic/libc.so", "apex_manifest.pb")):
        raise ValueError("Incomplete EROFS runtime metadata")
    return entries


def ext4_metadata(image, relative, entry_type):
    path = f"/{relative}"
    result = run(["debugfs", "-R", f"stat {path}", image])
    claimed_type, mode = re.search(r"Type:\s+(\w+)\s+Mode:\s+(\d+)", result).groups()
    owner, group = map(int, re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", result).groups())
    attrs = re.findall(r"^  (\S+) \(\d+\) = (.+)$", result, re.MULTILINE)
    if claimed_type != entry_type or len(attrs) != 1 or attrs[0][0] != "security.selinux":
        raise ValueError(f"Unsupported source xattrs or type at {path}")
    label = attrs[0][1].removesuffix(r'\000"').removeprefix('"')
    return INODE_TYPE[entry_type], owner, group, mode, label


def content_fingerprint(path):
    if path.is_symlink():
        return {"symlink": str(path.readlink())}
    if path.is_dir():
        return {"directory": True}
    return {"sha256": sha256(path.read_bytes()).hexdigest()}


def prepare(args):
    work = args.output.resolve()
    work.mkdir()
    tree = work / "tree"
    donor_tree = args.inputs / "donor/donor-runtime-payload"
    donor_metadata = erofs_metadata((args.inputs / "metadata/donor-runtime.txt").read_text(encoding="utf-8"))
    metadata = dict(donor_metadata)
    if donor_metadata.keys() & ARM32_ENTRIES.keys():
        raise ValueError("Donor already contains one of the proposed additions")
    for entry, kind in ARM32_ENTRIES.items():
        metadata[entry] = ext4_metadata(args.prior_payload, entry, kind)

    shutil.copytree(donor_tree, tree, symlinks=True)
    for entry, kind in ARM32_ENTRIES.items():
        target = tree / entry
        if kind == "directory":
            target.mkdir()
        else:
            shutil.copyfile(args.inputs / "prior" / entry, target)

    fs_config_path = work / "fs_config"
    file_contexts_path = work / "file_contexts"
    with fs_config_path.open("w", encoding="utf-8") as fs_config, file_contexts_path.open("w", encoding="utf-8") as file_contexts:
        for entry, (kind, owner, group, mode, context) in sorted(metadata.items()):
            fs_config.write(f"{entry or '/'} {owner} {group} {mode} capabilities=0\n")
            file_contexts.write(f"{re.escape('/' + entry)} {context}\n")

    image = work / "apex_payload.img"
    run([
        args.android_tools / "mkfs.erofs", "-zlz4hc", "-C4096", "-T0", "--mount-point=/",
        f"--fs-config-file={fs_config_path}", f"--file-contexts={file_contexts_path}", image, tree,
    ])
    extractor = args.android_tools / "extract.erofs"
    actual = erofs_metadata(run([extractor, "-i", image, "-p"]))
    if actual != metadata:
        diff = {name: {"want": metadata.get(name), "got": actual.get(name)}
                for name in (actual.keys() | metadata.keys()) if actual.get(name) != metadata.get(name)}
        raise ValueError(f"Rebuilt EROFS metadata differed: {diff}")

    readback = work / "readback"
    readback.mkdir()
    run([extractor, "-i", image, "-x", "-o", readback])
    extracted_image = readback / image.stem
    fingerprints = {}
    for entry in metadata:
        expected = content_fingerprint(tree / entry)
        actual = content_fingerprint(extracted_image / entry)
        if expected != actual:
            raise ValueError(f"Rebuilt EROFS regular-file or link content differs for /{entry}")
        fingerprints["/" + entry] = actual

    report = {
        "scope": "Offline EROFS readback. The APEX requires two signatures and a rebuilt verified system for boot testing.",
        "donor_entries_preserved": len(donor_metadata),
        "original_donor_files_preserved_including_manifest": True,
        "additions_from_prior_p3s": ["/" + path for path in ARM32_ENTRIES],
        "verified_metadata_included": ["object type", "numeric UID", "numeric GID", "POSIX mode", "SELinux label"],
        "filesystem_sha256": sha256(image.read_bytes()).hexdigest(),
        "entries": fingerprints,
    }
    (work / "readback.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Read verified EROFS with {len(donor_metadata)} preserved donor entries and {len(ARM32_ENTRIES)} ARM32 additions.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("prior_payload", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--android-tools", type=Path, default=Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin"))
    prepare(parser.parse_args())


if __name__ == "__main__":
    main()
