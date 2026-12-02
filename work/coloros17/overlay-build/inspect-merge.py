#!/usr/bin/env python3
"""Inspect the exact mounted donor trees, retaining path, data and inode metadata."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat


def walk(root):
    pending = [(".", root)]
    while pending:
        relative, path = pending.pop()
        info = path.lstat()
        yield relative, path, info
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(path) as entries:
                for child in sorted(entries, key=lambda item: item.name, reverse=True):
                    pending.append(((PurePosixPath(relative) / child.name).as_posix(), Path(child.path)))


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def label(path, xattrs):
    if "security.selinux" not in xattrs:
        return None
    return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0").decode("ascii")


def census(root, contents):
    entries = {}
    regular_sources = {}
    links = defaultdict(list)
    packed = apparent = 0
    for relative, path, info in walk(root):
        packed += info.st_blocks * 512
        apparent += info.st_size
        attrs = {}
        for name in os.listxattr(path, follow_symlinks=False):
            attrs[name] = os.getxattr(path, name, follow_symlinks=False).hex()
        item = [info.st_mode, info.st_uid, info.st_gid, info.st_mtime_ns, attrs]
        if stat.S_ISREG(info.st_mode):
            item.append(info.st_size)
            regular_sources[relative] = (info.st_dev, info.st_ino)
            if contents:
                item.append(digest(path))
        elif stat.S_ISLNK(info.st_mode):
            item.append(os.readlink(path))
        elif stat.S_ISCHR(info.st_mode) or stat.S_ISBLK(info.st_mode):
            item.append(info.st_rdev)
        entries[relative] = item
        if not stat.S_ISDIR(info.st_mode) and info.st_nlink > 1:
            links[(info.st_dev, info.st_ino)].append(relative)
    return {
        "entries": entries,
        "regular_sources": regular_sources,
        "apparent_bytes": apparent,
        "per_inode_allocated_bytes": packed,
        "hardlink_sets": sorted(sorted(paths) for paths in links.values() if len(paths) > 1),
    }


def compare(first, second, contents, prove_sources):
    reference = census(first, contents)
    other = census(second, contents)
    for path in sorted(reference["entries"].keys() | other["entries"].keys()):
        expected = reference["entries"].get(path)
        actual = other["entries"].get(path)
        if expected != actual:
            raise ValueError(f"Inode mismatch at {path}: {expected!r} != {actual!r}")
    if reference["hardlink_sets"] != other["hardlink_sets"]:
        raise ValueError("Hardlink path groups differ")
    identical_sources = 0
    independently_hashed = 0
    if prove_sources:
        for path, identity in reference["regular_sources"].items():
            if other["regular_sources"][path] == identity:
                identical_sources += 1
            else:
                if digest(first / path) != digest(second / path):
                    raise ValueError(f"File digest mismatch at {path}")
                independently_hashed += 1
    return {
        "entries": len(reference["entries"]),
        "files_hashed": contents,
        "regular_files": len(reference["regular_sources"]),
        "regular_files_with_identical_source_device_and_inode": identical_sources,
        "regular_files_verified_by_separate_hashes": independently_hashed,
        "hardlink_groups": len(reference["hardlink_sets"]),
        "original_st_blocks_bytes": reference["per_inode_allocated_bytes"],
        "result_st_blocks_bytes": other["per_inode_allocated_bytes"],
        "visible_apparent_bytes": reference["apparent_bytes"],
    }


def plan(fstab, roots, out):
    candidate = []
    for line in fstab.read_text().splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) != 5 or fields[2] != "overlay":
            continue
        device, target, _, options, manager = fields
        option_set = set(options.split(","))
        lower, = (option[9:] for option in option_set if option.startswith("lowerdir="))
        if not {"ro", "userxattr", "redirect_dir=nofollow"}.issubset(option_set):
            raise ValueError(f"Unexpected donor OverlayFS options at {target}")
        if "overlayfs_remove_missing_lowerdir" not in manager.split(","):
            raise ValueError(f"Expected missing paths to be pruned at {target}")
        if not PurePosixPath(target).is_absolute() or ".." in PurePosixPath(target).parts:
            raise ValueError(f"Unsafe donor overlay target {target}")
        directories = []
        directory_labels = {}
        labels = Counter()
        special = []
        entries = 0
        for name in lower.split(":"):
            if not PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts:
                raise ValueError(f"Unsafe donor overlay source {name}")
            root = roots / name.lstrip("/")
            if not root.is_dir():
                continue
            directories.append(name)
            directory_labels[name] = label(root, os.listxattr(root, follow_symlinks=False))
            for _, file, info in walk(root):
                entries += 1
                xattrs = os.listxattr(file, follow_symlinks=False)
                labels[label(file, xattrs) or "<unlabelled>"] += 1
                attrs = sorted(attr for attr in xattrs if attr.startswith(("user.overlay.", "trusted.overlay.")))
                whiteout = stat.S_ISCHR(info.st_mode) and info.st_rdev == 0
                if attrs or whiteout:
                    special.append({"path": "/" + file.relative_to(roots).as_posix(),
                                    "overlay_xattrs": attrs, "whiteout_device": whiteout})
        if len(directories) == 1 and directories != [target]:
            raise ValueError(f"Non-base single lower source needs independent handling at {target}")
        if len(directories) > 1 and directories[-1] != target:
            raise ValueError(f"Missing original base directory at {target}")
        candidate.append({"device": device, "target": target, "sources_highest_precedence_first": directories,
                          "donor_mount_options": options.split(","),
                          "source_directory_labels": directory_labels, "source_label_counts": dict(labels),
                          "inspected_source_inodes": entries, "overlay_private_metadata": special})
    if len(candidate) != 9 or sum(len(row["sources_highest_precedence_first"]) > 1 for row in candidate) != 6:
        raise ValueError("The exact donor fstab must have six effective overlay rows")
    root_labels = {directory.name: label(directory, os.listxattr(directory, follow_symlinks=False))
                   for directory in sorted(roots.iterdir())}
    mountpoints = {}
    for partition in root_labels.keys() - {"system"}:
        inode = roots / "system" / partition
        mountpoints[partition] = inode.exists() and stat.S_ISDIR(inode.lstat().st_mode)
    audit = {"donor_fstab_sha256": digest(fstab), "partition_root_labels": root_labels,
             "donor_system_root_mountpoints": dict(sorted(mountpoints.items())), "overlay_rows": candidate}
    out.write_text(json.dumps(audit, indent=2) + "\n")
    return candidate


def render_fstab(audit_path, proof_path, output):
    audit = json.loads(audit_path.read_text())
    proof = json.loads(proof_path.read_text())
    confirmed_files = (proof["regular_files_with_identical_source_device_and_inode"]
                       + proof["regular_files_verified_by_separate_hashes"])
    if confirmed_files != proof["regular_files"] or confirmed_files == 0:
        raise ValueError("A complete overlay content comparison is required")
    if not all(audit["donor_system_root_mountpoints"].values()):
        raise ValueError("An original donor system-root mountpoint is missing")
    fragments = [
        "# SM-G998B first-stage ColorOS 17.0.1.203 read-only overlay fstab rows",
        "# Place after all verified EROFS lower partitions are configured.",
        f"# Donor fstab SHA-256 {audit['donor_fstab_sha256']}",
    ]
    for row in audit["overlay_rows"]:
        lowers = row["sources_highest_precedence_first"]
        if len(lowers) <= 1:
            continue
        if row["overlay_private_metadata"]:
            raise ValueError(f"Unsafe OverlayFS option change for {row['target']}")
        options = [item for item in row["donor_mount_options"]
                   if item != "userxattr" and not item.startswith("lowerdir=")]
        options.append("lowerdir=" + ":".join(lowers))
        fields = [row["device"], row["target"], "overlay", ",".join(options), "first_stage_mount"]
        fragments.append("\t".join(fields))
    if len(fragments) != 9:
        raise ValueError("Expected six verified first-stage overlay rows")
    with output.open("x") as stream:
        stream.write("\n".join(fragments) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    compare_parser = commands.add_parser("compare")
    compare_parser.add_argument("reference", type=Path)
    compare_parser.add_argument("candidate", type=Path)
    proof = compare_parser.add_mutually_exclusive_group()
    proof.add_argument("--hash", action="store_true", dest="contents")
    proof.add_argument("--same-source", action="store_true")
    plan_parser = commands.add_parser("plan")
    plan_parser.add_argument("fstab", type=Path)
    plan_parser.add_argument("roots", type=Path)
    plan_parser.add_argument("report", type=Path)
    fstab_parser = commands.add_parser("fstab")
    fstab_parser.add_argument("audit", type=Path)
    fstab_parser.add_argument("proof", type=Path)
    fstab_parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.command == "compare":
        result = compare(args.reference, args.candidate, args.contents, args.same_source)
        print(json.dumps(result, indent=2))
    elif args.command == "plan":
        rows = plan(args.fstab, args.roots, args.report)
        for row in rows:
            sources = row["sources_highest_precedence_first"]
            if len(sources) > 1:
                print(row["target"], ":".join(sources), len(row["overlay_private_metadata"]), sep="\t")
    else:
        render_fstab(args.audit, args.proof, args.output)


if __name__ == "__main__":
    main()
