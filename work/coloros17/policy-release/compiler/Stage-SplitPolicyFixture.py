#!/usr/bin/env python3
"""Install a checked SELinux branch into a single verified ext4 fixture copy."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


STOCK = {
    "vendor": "2003e33009bb9932960cdfe7ba17e673fcde7d48c9f54643c434da317a8d2465",
    "odm": "95414ddd5d1f0fcb62f31adc7825b7f87bee5a12799ed518b4a14832fe515cc6",
}
BRIDGE_SHA256 = "f68faabd15d89607f2183b61818f6694f08d5cfdff96e407d4fa7b02ea1db1b1"
ROOT = "/etc/selinux"
PATH = re.compile(r"[/a-zA-Z0-9._-]+")


def digest(file, offset=0):
    with file.open("rb") as data:
        data.seek(offset)
        return hashlib.file_digest(data, "sha256").hexdigest()


def command(*args):
    return subprocess.run(args, capture_output=True, check=True, text=True, encoding="utf-8")


def debugfs(image, statement):
    return command("debugfs", "-R", statement, str(image)).stdout


def debugfs_path(path):
    value = str(path)
    if not PATH.fullmatch(value):
        raise ValueError(f"Expected a simple verified fixture path, got {value}")
    return value


def stat_metadata(image, path):
    metadata = debugfs(image, f"stat {path}")
    mode = re.search(r"Type: regular\s+Mode:\s+([0-7]+)\s+Flags:\s+(\S+)", metadata)
    ownership = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+(\d+)", metadata)
    times = dict(re.findall(r"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", metadata))
    links = re.search(r"Links:\s+(\d+)", metadata)
    if not mode or not ownership or len(times) != 4 or links is None or links[1] != "1":
        raise ValueError(f"Could not match exact stock metadata for {path}")
    sizes = dict(re.findall(r"(?m)^\s+([\w.]+) \((\d+)\) =", debugfs(image, f"ea_list {path}")))
    if not sizes:
        raise ValueError(f"Expected labeled ext4 file {path}")
    return {
        "mode": mode[1], "flags": mode[2], "uid": ownership[1], "gid": ownership[2],
        "project": ownership[3], "times": times, "xattr_sizes": sizes,
    }


def read_xattr(image, path, attr, out, size):
    debugfs(image, f"ea_get -f {debugfs_path(out)} {path} {attr}")
    if out.stat().st_size != int(size):
        raise ValueError(f"Could not read the complete {attr} value from {path}")


def edit_commands(destination, content, expected, attrs, replace):
    args = [f"rm {destination}"] if replace else []
    args.append(f"write {debugfs_path(content)} {destination}")
    for field, value in (
        ("mode", "0100" + expected["mode"][-3:]),
        ("uid", expected["uid"]), ("gid", expected["gid"]), ("projid", expected["project"]),
    ):
        args.append(f"set_inode_field {destination} {field} {value}")
    for attr, path in attrs.items():
        args.append(f"ea_set -f {debugfs_path(path)} {destination} {attr}")
    for key, value in expected["times"].items():
        args.append(f"set_inode_field {destination} {key} {value}")
    return args


def collect_updates(release, partition, revision, bridge_sha256):
    compiler = release / "compiler"
    if partition == "vendor":
        bridged = release / f"legacy-bridge-{revision}/plat_pub_versioned.cil"
        narrowed = compiler / "subtraction-bridged/vendor_sepolicy.strict-subtraction.cil"
        provenance = json.loads((narrowed.parent / "provenance.json").read_bytes())
        expected_bridge = bridge_sha256 or BRIDGE_SHA256
        if digest(bridged) != expected_bridge or digest(narrowed) != provenance["extended"]["output_sha256"]:
            raise ValueError("Bridged vendor policy bytes differ from the verified edits")
        return {name: (source, name) for name, source in (
            ("plat_pub_versioned.cil", bridged), ("vendor_sepolicy.cil", narrowed),
        )}

    strict = compiler / f"strict-precise-{revision}"
    if (strict / "strict.exit").read_text().strip() != "0":
        raise ValueError(f"The combined {revision} CIL policy did not pass strict compilation")
    audit = json.loads((strict / "policy-audit.json").read_bytes())
    if not audit["all_removed_grants_exactly_match_resolved_conflicts"] or audit["total_added_grants"]:
        raise ValueError(f"The strict {revision} policy changed unrelated access rights")
    if bridge_sha256 and not (strict / f"v2-to-{revision}.json").exists():
        raise ValueError(f"{revision} has not passed its exact boot-permission comparison")
    precompiled = strict / "compiler-check-only.policy"
    deny_source = compiler / f"{revision}-precise-deny.cil"
    updates = {
        "precompiled_sepolicy": (precompiled, "precompiled_sepolicy"),
        "odm_sepolicy.cil": (deny_source, "odm_sepolicy.cil" if bridge_sha256 else "precompiled_sepolicy"),
    }
    for partition_name in ("plat", "system_ext", "product"):
        name = f"{partition_name}_sepolicy_and_mapping.sha256"
        source = release / "selection" / name
        if not re.fullmatch(b"[0-9a-f]{64}\n", source.read_bytes()):
            raise ValueError(f"Unexpected split policy digest {name}")
        destination = f"precompiled_sepolicy.{name}"
        updates[destination] = source, destination
    return updates


def before_edit(image, fixture_dir, partition, prior_fixture):
    before_sha = digest(image)
    expected = prior_fixture["fixture_sha256"] if prior_fixture else STOCK[partition]
    if before_sha != expected or not (fixture_dir / f"{partition}.before-fsck.log").exists():
        raise ValueError("The fixture is not the verified, filesystem-checked stock clone")
    fields = command("dumpe2fs", "-h", str(image)).stdout
    block_count = re.search(r"(?m)^Block count:\s+(\d+)", fields)
    block_size = re.search(r"(?m)^Block size:\s+(\d+)", fields)
    if not block_count or not block_size:
        raise ValueError("Could not locate the verified ext4 extent")
    offset = int(block_count[1]) * int(block_size[1])
    return before_sha, offset, digest(image, offset), image.stat().st_size


def stage(release, partition, revision, bridge_sha256):
    fixtures = release / "fixtures"
    image = fixtures / f"{partition}.policy-fixture.img"
    provenance_path = fixtures / f"{partition}.provenance.json"
    prior_fixture = None
    if bridge_sha256:
        prior_fixture = json.loads(provenance_path.read_bytes())
        if (prior_fixture["original_sha256"] != STOCK[partition]
                or prior_fixture.get("revision", "v2") != "v2"
                or prior_fixture["partition"] != partition):
            raise ValueError(f"Expected a verified V2 fixture receipt before updating to {revision}")
    updates = collect_updates(release, partition, revision, bridge_sha256)
    before_sha, offset, trailer, before_size = before_edit(image, fixtures, partition, prior_fixture)
    if prior_fixture and (prior_fixture["bytes"] != before_size
                          or prior_fixture["outside_filesystem_sha256"] != trailer):
        raise ValueError("The V2 fixture geometry or original trailer differs from its receipt")
    receipts = []
    with tempfile.TemporaryDirectory(prefix=f"{partition}-ext4-edit-", dir=fixtures) as tmp:
        work = Path(tmp)
        commands = []
        validation = {}
        for name, (source, template) in updates.items():
            path = f"{ROOT}/{name}"
            origin = f"{ROOT}/{template}"
            metadata = stat_metadata(image, origin)
            attrs = {}
            for attr, size in metadata["xattr_sizes"].items():
                output = work / f"{name}.{attr}.original"
                read_xattr(image, origin, attr, output, size)
                attrs[attr] = output
            replace = name == template
            changed = True
            if replace and prior_fixture:
                existing = work / f"{name}.previous-content"
                debugfs(image, f"dump {path} {debugfs_path(existing)}")
                changed = digest(existing) != digest(source)
            if changed:
                commands.extend(edit_commands(path, source, metadata, attrs, replace))
            validation[name] = path, source, metadata, attrs, changed

        edits = work / "debugfs-edits.txt"
        edits.write_text("\n".join(commands) + "\n", encoding="utf-8")
        edited = command("debugfs", "-w", "-f", str(edits), str(image))
        (fixtures / f"{partition}.debugfs-edit.log").write_text(edited.stdout + edited.stderr, encoding="utf-8")

        for name, (path, source, metadata, attrs, changed) in validation.items():
            readback = work / f"{name}.readback"
            debugfs(image, f"dump {path} {debugfs_path(readback)}")
            if digest(readback) != digest(source) or stat_metadata(image, path) != metadata:
                raise ValueError(f"Edited file bytes or core inode metadata differ for {path}")
            for attr, original in attrs.items():
                checked = work / f"{name}.{attr}.readback"
                read_xattr(image, path, attr, checked, metadata["xattr_sizes"][attr])
                if digest(checked) != digest(original):
                    raise ValueError(f"Edited file {attr} differs for {path}")
            receipts.append({"path": path, "sha256": digest(readback), "updated_in_revision": changed,
                             "core_inode_metadata": metadata,
                             "preserved_xattr_sha256": {key: digest(file) for key, file in attrs.items()}})
    fsck = command("e2fsck", "-f", "-n", str(image))
    (fixtures / f"{partition}.after-fsck.log").write_text(fsck.stdout + fsck.stderr, encoding="utf-8")
    if image.stat().st_size != before_size or digest(image, offset) != trailer:
        raise ValueError("Fixture length or the bytes beyond the ext4 filesystem changed")
    data = {
        "scope": "Host-only ext4 policy fixture. The prior integrity trailer still requires replacement.",
        "partition": partition,
        "revision": revision,
        "original_sha256": STOCK[partition],
        "fixture_sha256": digest(image),
        "bytes": before_size,
        "outside_filesystem_sha256": trailer,
        "files": receipts,
    }
    if prior_fixture:
        data["verified_v2_fixture_sha256"] = before_sha
        receipt = fixtures / f"{partition}.v2.provenance.json"
        with receipt.open("x", encoding="utf-8") as file:
            file.write(provenance_path.read_text(encoding="utf-8"))
    provenance_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"{partition} policy fixture verified, including ext4 property and xattr readback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partition", choices=("vendor", "odm"))
    parser.add_argument("--revision", choices=("v2", "v3", "v4"), default="v2")
    parser.add_argument("--bridge-sha256")
    args = parser.parse_args()
    if args.revision == "v2" and args.bridge_sha256:
        parser.error("V2 uses the original verified built-in bridge SHA-256")
    if args.revision != "v2" and not re.fullmatch(r"[0-9a-f]{64}", args.bridge_sha256 or ""):
        parser.error("V3 and V4 need the verified lowercase bridge SHA-256")
    stage(Path(__file__).resolve().parents[1], args.partition, args.revision, args.bridge_sha256)


if __name__ == "__main__":
    main()
