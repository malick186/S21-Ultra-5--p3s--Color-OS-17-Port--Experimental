#!/usr/bin/env python3
"""Stage and optionally owner-sign RC9's Samsung ultrasonic fingerprint declaration."""

import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import sys
import tempfile
from xml.etree import ElementTree


HERE = Path(__file__).resolve().parent
SOURCE = "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f"
SOURCE_PROPS = "f05adc576e32693f43eea578985b16feac0c2c398ce8e973e409c6281a1c363b"
SYSTEM = "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1"
MY_PRODUCT = "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756"
PATH = "/etc/build.prop"
PROPERTY = b"persist.vendor.fingerprint.sensor_type"
RULE = PROPERTY + b"=ultrasonic"
COMMENT = b"# Do not write image version and type prop for /system_ext.oneplus_gdpr_phone"
EXTENT = (0, 0, 8215, 8215, 350343168, 350347264, 4096)
FEATURE_PATH = "/etc/permissions/vendor-oplus-hardware-biometrics-fingerprintpay.xml"
FEATURE = "com.oplus.software.fp.ultrasonic_support"
FEATURE_SHA = "c41cba08db9e7b45581795e2d83b09a073728ee803a9aa789457429de73fbfce"
FEATURE_EXTENT = (0, 0, 251, 251, 357997296, 357997547, 251)
LABEL = "fingerprint-type"
MOUNTS = "system_ext|system/system_ext|system_root/system/system_ext|tmp/system_ext|mnt/system_ext"
TOOLS = runpy.run_path(str(HERE / "stage-rc7-system.py"))
INTEGRITY = runpy.run_path(str(HERE / "stage-rc9-codec-boost.py"))
PHYSICAL = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))["PHYSICAL_COMPANIONS"]
AVB = runpy.run_path(str(TOOLS["AVB"]))
MAKE_TAIL = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
REPLACE = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))["replace_cluster"]
READ, DIGEST, EROFS = (TOOLS[name] for name in ("read", "hash_file", "EROFS"))
TOTAL, CORE = (INTEGRITY[name] for name in ("IMAGE_BYTES", "CORE_BYTES"))
DUMP = EROFS / "dump.erofs"


def edited_properties(original):
    if TOOLS["digest"](original) != SOURCE_PROPS or PROPERTY in original or original.count(COMMENT) != 1:
        raise ValueError("The System Ext build properties differ from the audited source")
    revised = original.replace(COMMENT, RULE.ljust(len(COMMENT)), 1)
    active = lambda data: [line.strip() for line in data.splitlines() if line.strip() and not line.startswith(b"#")]
    before, after = active(original), active(revised)
    if len(revised) != len(original) or after.count(RULE) != 1 or [line for line in after if line != RULE] != before:
        raise ValueError("The edit must add only the ultrasonic declaration")
    return revised


def edited_features(original):
    if TOOLS["digest"](original) != FEATURE_SHA:
        raise ValueError("Expected the exact shipped fingerprint library declaration")
    tree = ElementTree.fromstring(original)
    library, = tree
    if tree.tag != "permissions" or library.tag != "library":
        raise ValueError("Unexpected fingerprint permission-file structure")
    library_metadata = dict(library.attrib)
    tree.text = None
    library.tail = None
    ElementTree.SubElement(tree, "feature", name=FEATURE)
    revised = ElementTree.tostring(tree, encoding="utf-8").replace(b" />", b"/>")
    check = ElementTree.fromstring(revised)
    if len(revised) != len(original) or [(item.tag, item.attrib) for item in check] != [
            ("library", library_metadata), ("feature", {"name": FEATURE})]:
        raise ValueError("The feature edit must preserve the library and its original EROFS extent size")
    return revised


def audit(source, candidate, edits):
    for path, _original, revised, extent, geometry in edits:
        if READ(DUMP, "--cat", f"--path={path}", candidate) != revised:
            raise ValueError(f"System Ext payload readback failed for {path}")
        if READ(DUMP, "-e", f"--path={path}", candidate) != geometry:
            raise ValueError(f"The inode or its extent changed for {path}")
    if source.stat().st_size != candidate.stat().st_size:
        raise ValueError("The System Ext image geometry changed")
    regions = sorted(edit[3][4:6] for edit in edits)
    with source.open("rb") as left, candidate.open("rb") as right:
        for offset in range(0, CORE, 4 << 20):
            size = min(4 << 20, CORE - offset)
            old, new = left.read(size), right.read(size)
            if old == new:
                continue
            cursor = 0
            for start, finish in regions:
                low, high = max(0, start - offset), min(size, finish - offset)
                if low < high:
                    if old[cursor:low] != new[cursor:low]:
                        raise ValueError("Unexpected changes outside the intended file extents")
                    cursor = high
            if old[cursor:] != new[cursor:]:
                raise ValueError("Unexpected file data, inode, or xattr change outside the intended extents")
    READ(sys.executable, TOOLS["AVB"], "verify_image", "--image", candidate)
    READ(EROFS / "fsck.erofs", "--extract", candidate)


def inputs(source):
    if source.stat().st_size != TOTAL or DIGEST(source) != SOURCE:
        raise ValueError("Expected the exact installed RC9 System Ext")
    contexts = READ(DUMP, "--cat", "--path=/etc/selinux/system_ext_property_contexts", source)
    labels = [line.split()[:2] for line in contexts.splitlines() if line.split()[:1] == [PROPERTY]]
    if labels != [[PROPERTY, b"u:object_r:oppo_fingerprint_prop:s0"]]:
        raise ValueError("Expected the shipped ColorOS fingerprint property label")
    edits = []
    for path, extent, edit in ((PATH, EXTENT, edited_properties), (FEATURE_PATH, FEATURE_EXTENT, edited_features)):
        geometry = READ(DUMP, "-e", f"--path={path}", source)
        if [tuple(map(int, row)) for row in TOOLS["EXTENTS"].findall(geometry)] != [extent]:
            raise ValueError(f"Unexpected System Ext extent for {path}")
        original = READ(DUMP, "--cat", f"--path={path}", source)
        edits.append((path, original, edit(original), extent, geometry))
    return edits


def stage(source, output):
    if not output.parent.is_dir() or output.exists():
        raise ValueError("Choose a fresh staging directory")
    edits = inputs(source)
    with tempfile.TemporaryDirectory(prefix="rc9-fingerprint-type-", dir=output.parent) as folder:
        staged = Path(folder) / "verified"
        staged.mkdir()
        image = staged / "system_ext.img"
        shutil.copyfile(source, image)
        for _path, original, revised, extent, _geometry in edits:
            REPLACE(source, image, original, revised, extent)
        with source.open("rb") as stream:
            stream.seek(CORE)
            old_tail = stream.read()
        tail = INTEGRITY["integrity_tail"](AVB, MAKE_TAIL, image, old_tail)
        with image.open("r+b") as stream:
            stream.seek(CORE)
            stream.write(tail)
        audit(source, image, edits)
        receipt = {
            "model": "SM-G998B", "source_system_ext_sha256": SOURCE,
            "system_ext_sha256": DIGEST(image), "property_file": "/system_ext" + PATH,
            "property": RULE.decode(), "property_label": "u:object_r:oppo_fingerprint_prop:s0",
            "feature": FEATURE, "feature_file": "/system_ext" + FEATURE_PATH,
            "changed_filesystem_extents": [EXTENT, FEATURE_EXTENT], "image_bytes": TOTAL,
            "inode_and_xattrs_preserved": True,
            "erofs_and_standalone_avb_verified": True, "compiled_selinux_policy_changed": False,
            "sensor_location_changed": False, "biometric_callbacks_changed": False,
            "handset_execution_verified": False,
        }
        (staged / "system-ext-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(json.dumps(receipt, indent=2), flush=True)


def package(source, staged, updater, output, vendor, odm, product):
    if not output.parent.is_dir() or output.exists():
        raise ValueError("Choose a fresh release directory")
    if any(not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in (vendor, odm, product)):
        raise ValueError("Pin the post-update Vendor, ODM, and Product image SHA-256 digests")
    receipt = json.loads((staged / "system-ext-receipt.json").read_text())
    image = staged / "system_ext.img"
    edits = inputs(source)
    audit(source, image, edits)
    target = DIGEST(image)
    if receipt["system_ext_sha256"] != target:
        raise ValueError("The staged System Ext no longer matches its verified hash")
    shared = {"system": SYSTEM, "vendor": vendor, "product": product, "my_product": MY_PRODUCT, "odm": odm}
    helpers = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    regions = [edit[3][4:6] for edit in edits]

    def verify_ranges(ranges, _positions, block):
        if block != 4096:
            raise ValueError("Unexpected recovery block size")
        allowed = {index for start, finish in regions
                   for index in range(start // block, (finish + block - 1) // block)}
        changed = {index for first, end in ranges for index in range(first, min(end, CORE // block))}
        if changed != allowed or not any(end * block > CORE for _, end in ranges):
            raise ValueError("Recovery transfer differs from the measured property and feature blocks plus AVB tree")

    with tempfile.TemporaryDirectory(prefix="rc9-fingerprint-type-sign-", dir=output.parent) as folder:
        signed = Path(folder) / "verified"
        signed.mkdir()
        helpers["build_pair"](
            updater, source, image, signed, partition="system_ext", label=LABEL, mount_pattern=MOUNTS,
            expected_hashes=(SOURCE, target), image_bytes=TOTAL, validate_delta=verify_ranges,
            companion_hashes=shared, include_preflight=True, reproducible=True,
            guard_factory=lambda before, after: profile["guard"](
                before, after, TOTAL, shared, partition="system_ext", mount_pattern=MOUNTS,
                description="RC9 ultrasonic fingerprint type", physical_companions=PHYSICAL),
        )
        receipt["required_companion_sha256"] = shared
        (signed / "system-ext-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        signed.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, path_arguments in (("stage", ("source", "output")),
                                 ("package", ("source", "staged", "updater", "output"))):
        sub = commands.add_parser(name)
        for path in path_arguments:
            sub.add_argument(f"--{path}", type=Path, required=True)
    for partition in ("vendor", "odm", "product"):
        sub.add_argument(f"--{partition}", required=True)
    arguments = vars(parser.parse_args())
    command = arguments.pop("command")
    (stage if command == "stage" else package)(**arguments)
