#!/usr/bin/env python3
"""Reproduce the tested Monster partition table and add one ColorOS volume offline."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
HISTORY = PROJECT.parents[1] / "outputs/SM-G998B-ColorOS-17-RC4-boot-first"
MONSTER_ZIP = "28fc2eec0fd690c4956bfe146c55bf7e1fa350cad50b2ede9d493ad8e88159e0"
DONOR = "fb5d2252df926d340cede14b625efa0ec52985466a3c302b0a3124b2d57aa519"
VOLUME = "my_manifest"
STOCK = "G998BXXSJHZC2"
MONSTER = "S942BXXU5CZJJ"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def verify_sources(archive, helper):
    provenance = helper["pinned_control"]()
    if digest(archive) != MONSTER_ZIP:
        raise ValueError("Unexpected MonsterROM Stability 1.3 RC1 archive")
    _, boot = helper["load_control"](archive, provenance)
    flash = json.loads((HISTORY / "SM-G998B-OneUI-Stability-1.3-RC1-live-flash.json").read_text())
    proof = json.loads((HISTORY / "SM-G998B-OneUI-Stability-1.3-RC1-android.json").read_text())
    android = proof["android"]
    if ({name: flash["partitions"][name] for name in provenance} != provenance
            or flash["bootloader"] != STOCK or not flash["installer_success"]
            or proof["expected_prereboot_boot_sha256"] != provenance["boot"]
            or android["ro.build.version.incremental"] != MONSTER
            or android["ro.build.version.release"] != "17"
            or android["sys.boot_completed"] != "1" or android["selinux"] != "Enforcing"):
        raise ValueError("The source archive does not match the hardware-verified control")
    with ZipFile(archive) as ota:
        manifest = json.loads(ota.read("STABILITY_BUILD.json"))
        empty = ota.read("unsparse_super_empty.img")
    expected = {name: count * 512 for name, _, count in helper["BASELINE_LAYOUT"]}
    if ({name: row["bytes"] for name, row in manifest["images"].items()} != expected
            or manifest["required_firmware"] != STOCK):
        raise ValueError("Unexpected archive layout or hardware firmware")
    return boot, empty, provenance, manifest["images"]


def layout(lpdump, metadata):
    result = subprocess.check_output([lpdump, metadata], text=True)
    pattern = r"^super: (\d+) \.\. (\d+): ([a-z_]+) \((\d+) sectors\)$"
    extents = {name: (int(start), int(count)) for start, end, name, count
               in re.findall(pattern, result, flags=re.M) if int(end) == int(start) + int(count)}
    if ("Metadata version: 10.0" not in result or "Metadata slot count: 2" not in result
            or "First sector: 2048" not in result or "Maximum size: 11739856896 bytes" not in result):
        raise ValueError("Unexpected native liblp geometry")
    return result, extents


def compile_editor(android_tools, target, source=None):
    vendor = android_tools / "vendor"
    libraries = android_tools / "build/vendor"
    args = ["c++", "-std=c++20", "-O2", "-I", vendor / "core/fs_mgr/liblp/include",
            "-I", vendor / "libbase/include", source or HERE / "MonsterBaselineDelta.cpp", "-o", target,
            "-Wl,--start-group"]
    args.extend(libraries / path for path in (
        "libliblp.a", "liblibbase.a", "libliblog.a", "liblibsparse.a", "fmtlib/libfmt.a",
        "liblibext4.a", "boringssl/libcrypto.a"))
    subprocess.run([*args, "-Wl,--end-group", "-lz", "-pthread"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("monster_zip", type=Path)
    parser.add_argument("android_tools", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    helper = runpy.run_path(str(PROJECT / "release-signing/build-boot-diagnostic-package.py"))
    _, empty, boot_hashes, monster_images = verify_sources(args.monster_zip, helper)
    donor = PROJECT / "firmware/donor-eu203/aux-images/my_manifest.img"
    if donor.stat().st_size != 434176 or digest(donor) != DONOR:
        raise ValueError("The intended ColorOS donor image does not match the recorded source")
    with tempfile.TemporaryDirectory(prefix="p3s-monster-delta-") as directory:
        work = Path(directory)
        source, before, delta, rollback = (work / name for name in ("empty", "before", "delta", "rollback"))
        source.write_bytes(empty)
        compile_editor(args.android_tools, work / "monster-delta")
        subprocess.run([work / "monster-delta", source, before, delta, rollback], check=True)
        lpdump = args.android_tools / "build/vendor/lpdump"
        before_dump, measured = layout(lpdump, before)
        after_dump, extended = layout(lpdump, delta)
        expected = {name: (start, sectors) for name, start, sectors in helper["BASELINE_LAYOUT"]}
        if measured != expected or set(extended) != {*expected, VOLUME} or any(
                extended[name] != extent for name, extent in expected.items()):
            raise ValueError("The first increment changed the measured Monster layout")
        if extended[VOLUME][1] * 512 != donor.stat().st_size or "Name: my_manifest\n  Group: group_basic\n  Attributes: readonly" not in after_dump:
            raise ValueError("Unexpected donor extent or attributes")
        if rollback.read_bytes() != before.read_bytes():
            raise ValueError("The rollback did not reproduce the exact offline baseline metadata")
        args.output.mkdir()
        for output_name, content in (("OFFLINE-baseline.metadata", before.read_bytes()),
                                     ("OFFLINE-monster-plus-my_manifest.metadata", delta.read_bytes()),
                                     ("my_manifest.img", donor.read_bytes())):
            (args.output / output_name).write_bytes(content)
        (args.output / "baseline-lpdump.txt").write_text(before_dump)
        (args.output / "increment-lpdump.txt").write_text(after_dump)
        result = {
            "scope": "Offline logical-partition fixture. Hardware state unchanged.",
            "model": "SM-G998B", "firmware": STOCK, "monster_android_build": MONSTER,
            "monster_zip_sha256": MONSTER_ZIP, "retained_boot_images": boot_hashes,
            "retained_logical_images": monster_images,
            "added_partition": {"name": VOLUME, "group": "group_basic", "readonly": True,
                                "start_sector": extended[VOLUME][0], "bytes": donor.stat().st_size,
                                "sha256": DONOR},
            "monster_extent_layout_matches_capture": True, "baseline_metadata_roundtrip_exact": True,
            "baseline_metadata_sha256": digest(before), "delta_metadata_sha256": digest(delta),
            "installer_produced": False,
        }
        (args.output / "baseline-and-increment.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
