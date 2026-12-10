#!/usr/bin/env python3
"""Build guarded RC9 updates for the SystemUI fingerprint sensor property."""

import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
MEDIA = runpy.run_path(str(HERE / "build-rc9-legacy-media-odm.py"))
FP = runpy.run_path(str(HERE / "build-rc9-fingerprint-type.py"))
STAGE, CAMERA, EXT4, AUDIO = (MEDIA[name] for name in ("STAGE", "CAMERA", "EXT4", "AUDIO"))
PACKAGE = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
PROFILE = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))

ODM_SOURCE = "dc30d4ab1e3030d0c3dd026cdec34b031577bd67e8e8d0b17781a38aac5ae54c"
ODM_TARGET = "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f"
CIL_SOURCE = "e8b54e84bc6f07bf30cee9ad754aea19356911d320a1a4c00852b1e126ab8730"
POLICY_SOURCE = "cecfa83fae45b9363ee68cbbcac10ddabe08f5d016578f83ad51aa69574578f7"
SYSTEM_EXT_SOURCE = "96658ae4689bf55540d891ba86d81e8d7511d13c64276c576e0bcde334127069"
CONTEXT_SOURCE = "7a36f2c2d11f51b68b0fee4b1b021ea7776252229c8f1e51fbe90bf29b097c5a"
COMPANIONS = {
    "system": FP["SYSTEM"],
    "product": "a028b62b31d38cdf4a067efe80ff0cce131d691927e49f1462ef7249a8da027d",
    "vendor": "17f87867e6106f43493901d502d86567587513027e1127e33acbb98a86f61255",
    "my_product": FP["MY_PRODUCT"],
}
CONTEXT_PATH = "/etc/selinux/system_ext_property_contexts"
EXTENT = (1, 59260, 88045, 28785, 369369088, 369377280, 8192)
CONTEXT_MARKER = (b'#line 1 "out/soong/.intermediates/system/sepolicy/contexts/'
                  b'system_ext_property_contexts/android_common/qssi_64/newline"')
GEOMETRY_CONTEXT_SLOT = (CONTEXT_MARKER + b'\n\n#line 1 "vendor/oplus/system/sepolicy/'
                         b'ossi_qcom/private/property_contexts"')
PROPS_SOURCE = "c5b86d24499c0882a95b405f02c9f9ce10600099dd118d9c997d40a23379ad3b"
GEOMETRY_PROP_SLOTS = (
    b"# from generate-common-build-props\n# These properties identify this partition image.",
    b"# from variable PRODUCT_SYSTEM_EXT_PROPERTIES\n####################################",
)
GEOMETRY_PROPS = {
    "persist.vendor.fingerprint.optical.iconlocation": 800,
    "persist.vendor.fingerprint.optical.iconsize": 300,
}
OLD = "oppo_fingerprint_prop"
NEW = "p3s_fp_sensor_ui_prop"
PROPERTY = FP["PROPERTY"].decode()
READERS = ("dumpstate", "init", "postmanservice_app", "priv_app", "priv_app_36",
           "surfaceflinger", "system_app", "system_server", "vmlauncher_app")
UI = "platform_app"
READ_ACCESS = ("getattr", "open", "read", "map")
DECLARATION = f"(type {NEW})\n(roletype object_r {NEW})\n" + "".join(
    f"(typeattributeset {attribute} ({NEW}))\n"
    for attribute in ("property_type", "system_property_type", "system_public_property_type")
)
RULES = "".join(f"(allow {domain} {NEW} (file ({' '.join(READ_ACCESS)})))\n"
                for domain in (*READERS, UI))


def audit_policy(before, declared, after, sources):
    compare = subprocess.run([PROJECT / "rc6-policy/compare-property-policy", declared, after],
                             capture_output=True, text=True, check=False)
    if compare.returncode != 1:
        raise ValueError(f"Unexpected raw policy comparison exit: {compare.stderr}")
    for line in compare.stdout.splitlines():
        row = line.split("\t")
        if row[0] == "SUMMARY" and row[-2] == "0":
            continue
        if (len(row) != 8 or row[0] != "AV" or row[1] not in (*READERS, UI)
                or row[2:5] != [NEW, "file", "00000000"] or row[6]
                or not set(row[7].split()) <= set(READ_ACCESS)):
            raise ValueError(f"Unexpected raw policy authorization: {line}")

    query = STAGE["FMQ"]["query"]
    source_text = [path.read_text() for path in sources]
    names = sorted({name for data in source_text for name in re.findall(r"^\(type (\S+)\)$", data, re.M)})
    matches = query(before, [f"match\t{name}\tdomain\t{name}\n" for name in names])
    domains = sorted(name for name in names if matches[name] == ["match"])
    matches = query(before, [f"match\t{name}\tappdomain\t{name}\n" for name in domains])
    contexts = [(domain, level) for domain in domains for level in
                (("s0", "s0:c512,c768") if matches[domain] == ["match"] else ("s0",))]
    if (UI, "s0:c512,c768") not in contexts or len(domains) != 693:
        raise ValueError("The audited domains must include the exact live SystemUI context")
    operations = [("file", perm) for perm in READ_ACCESS] + [("property_service", "set")]
    requests = [f"permit\t{prop}/{domain}/{level}/{perm}\tu:r:{domain}:{level}\t"
                f"u:object_r:{prop}:s0\t{kind}\t{perm}\n"
                for prop in (OLD, NEW) for domain, level in contexts for kind, perm in operations]
    old = query(before, [request for request in requests if request.startswith(f"permit\t{OLD}/")])
    new = query(after, requests)
    if any(new[key] != value for key, value in old.items()):
        raise ValueError("The permissions of a preexisting fingerprint property label changed")
    for domain, level in contexts:
        for kind, perm in operations:
            suffix = f"{domain}/{level}/{perm}"
            original = old[f"{OLD}/{suffix}"][0] == "allowed"
            candidate = new[f"{NEW}/{suffix}"][0] == "allowed"
            expected = domain == "init" if kind == "property_service" else domain in (*READERS, UI)
            if candidate != expected or candidate != (original or (domain == UI and kind == "file")):
                raise ValueError(f"Permission changed beyond SystemUI property reads: {suffix}")
    subprocess.run([PROJECT / "policy-release/check-release-policy", after, "--require-enforcing"], check=True)
    return {"raw_delta": compare.stdout.splitlines(), "contexts_audited": len(contexts),
            "retained_read_domains": READERS, "added_read_domain": UI, "write_domains": ["init"]}


def stage_odm(source, final, scratch):
    AUDIO["check_digest"](source, ODM_SOURCE)
    core, size, _ = EXT4["RC5"]["odm"]
    raw = source.read_bytes()
    if len(raw) != size:
        raise ValueError("Unexpected ODM image size")
    run = EXT4["run"]
    original = scratch / "original.ext4"
    original.write_bytes(raw[:core])
    final.write_bytes(raw[:core])
    run("e2fsck", "-fn", original)
    avbtool = STAGE["AVBTOOL"]
    avb, builder, salt = EXT4["tail_descriptor"](avbtool, original, raw[core:], "odm")
    pins = [(digest, AUDIO["WORKSPACE"] / path) for digest, path in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected strict policy compiler inputs")
    for digest, path in pins:
        AUDIO["check_digest"](path, digest)
    compiler, sources = pins[0][1], [path for _, path in pins[1:-1]]
    original_cil = scratch / "base.cil"
    original_cil.write_bytes(STAGE["cat"](original, "/etc/selinux/odm_sepolicy.cil"))
    AUDIO["check_digest"](original_cil, CIL_SOURCE)
    compile_policy = AUDIO["compile_policy"]
    print("Compiling the pinned enforcing policy baseline", flush=True)
    baseline = compile_policy(compiler, sources, original_cil)
    AUDIO["check_digest"](baseline, POLICY_SOURCE)
    if STAGE["cat"](original, "/etc/selinux/precompiled_sepolicy") != baseline.read_bytes():
        raise ValueError("The installed precompiled ODM policy differs from the pinned CIL")
    print("Compiling the dedicated sensor-property context", flush=True)
    prefix = original_cil.read_bytes().rstrip(b"\n") + b"\n"
    declaration_cil = scratch / "declared.cil"
    declaration_cil.write_bytes(prefix + DECLARATION.encode())
    declared = compile_policy(compiler, sources, declaration_cil)
    cil = scratch / "fingerprint-property.cil"
    cil.write_bytes(prefix + (DECLARATION + RULES).encode())
    policy = compile_policy(compiler, sources, cil)
    print("Checking SELinux decisions for the original and dedicated property labels", flush=True)
    audit = audit_policy(baseline, declared, policy, [*sources, original_cil])
    updates = dict(zip(AUDIO["POLICY_FILES"], (cil, policy), strict=True))
    hashes = {name: AUDIO["digest"](path) for name, path in updates.items()}
    edits, (changed, free) = EXT4["install"](final, original, updates, "odm", scratch, expected_hashes=hashes)
    if not changed or free or EXT4["filesystem_geometry"](original) != EXT4["filesystem_geometry"](final):
        raise ValueError("Unexpected ODM filesystem delta")
    tree = STAGE["audit_tree"](original, final, edits, scratch)
    run("e2fsck", "-fn", final)
    _, length, tail = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, final, "odm", salt)
    if length != core or len(tail) != size - core:
        raise ValueError("Unexpected ODM AVB geometry")
    with final.open("ab") as stream:
        stream.write(tail)
    run(sys.executable, avbtool, "verify_image", "--image", final)
    h264 = CAMERA["H264"]
    h264["check_footers"](source, final, "odm", core)
    paths = ["/etc/selinux", *(f"/etc/selinux/{name}" for name in updates)]
    allowed = set().union(*(EXT4["metadata_blocks"](image) | EXT4["inode_blocks"](image, paths)
                           for image in (source, final)))
    receipt = {"source": ODM_SOURCE, "target": AUDIO["digest"](final), "size": size,
               "compiled_policy": AUDIO["digest"](policy), "policy_audit": audit,
               "preserved_tree": tree, "changed_blocks": changed}
    return receipt, lambda ranges, _, block: h264["verify_ranges"](
        ranges, block, core, size, (changed, allowed))


def active_lines(data):
    return [line.strip() for line in data.splitlines() if line.strip() and not line.startswith(b"#")]


def verify_additions(before, after, added):
    active = active_lines(after)
    if (any(active.count(line) != 1 for line in added)
            or [line for line in active if line not in added] != active_lines(before)):
        raise ValueError("The edit must preserve every existing active line")


def geometry_properties(source):
    read, dump, path = FP["READ"], FP["DUMP"], FP["PATH"]
    original = read(dump, "--cat", f"--path={path}", source)
    geometry = read(dump, "-e", f"--path={path}", source)
    extent = FP["EXTENT"]
    rows = [tuple(map(int, row)) for row in FP["TOOLS"]["EXTENTS"].findall(geometry)]
    if FP["TOOLS"]["digest"](original) != PROPS_SOURCE or rows != [extent]:
        raise ValueError("Expected the current pinned build defaults and their single extent")
    declarations = [f"{name}={value}".encode() for name, value in GEOMETRY_PROPS.items()]
    revised = original
    for slot, declaration in zip(GEOMETRY_PROP_SLOTS, declarations, strict=True):
        if original.count(slot) != 1 or len(declaration) > len(slot):
            raise ValueError("Expected one generated header slot for each donor overlay property")
        revised = revised.replace(slot, declaration.ljust(len(slot)), 1)
    verify_additions(original, revised, declarations)
    return path, original, revised, extent, geometry


def stage_system_ext(source, final, *, include_geometry=False):
    read, dump = FP["READ"], FP["DUMP"]
    core, size = FP["CORE"], FP["TOTAL"]
    if source.stat().st_size != size or FP["DIGEST"](source) != SYSTEM_EXT_SOURCE:
        raise ValueError("Expected the exact installed RC9 System Ext")
    original = read(dump, "--cat", f"--path={CONTEXT_PATH}", source)
    if FP["TOOLS"]["digest"](original) != CONTEXT_SOURCE:
        raise ValueError("The property contexts differ from the audited source")
    old = f"{PROPERTY} u:object_r:{OLD}:s0".encode()
    new = f"{PROPERTY} u:object_r:{NEW}:s0 exact".encode()
    if len(new) > len(CONTEXT_MARKER) or original.splitlines().count(old) != 1 or new in original:
        raise ValueError("Expected the legacy property prefix and an unused exact mapping")
    geometry = read(dump, "-e", f"--path={CONTEXT_PATH}", source)
    extents = [tuple(map(int, row)) for row in FP["TOOLS"]["EXTENTS"].findall(geometry)]
    offset = original.rfind(b"\n" + CONTEXT_MARKER + b"\n") + 1
    end = offset + len(CONTEXT_MARKER)
    if EXTENT not in extents or not EXTENT[1] <= offset < end <= EXTENT[2]:
        raise ValueError("The generated comment slot is outside the verified extent")
    revised = original[:offset] + new.ljust(len(CONTEXT_MARKER)) + original[end:]
    added = [new]
    edits = []
    if include_geometry:
        if any(original.splitlines().count(f"{name} u:object_r:{OLD}:s0".encode()) != 1
               for name in GEOMETRY_PROPS):
            raise ValueError("Expected the shipped legacy geometry prefixes")
        exact_geometry = [f"{name} u:object_r:{NEW}:s0 exact".encode() for name in GEOMETRY_PROPS]
        mappings = b"\n".join(exact_geometry)
        start = original.index(GEOMETRY_CONTEXT_SLOT)
        stop = start + len(GEOMETRY_CONTEXT_SLOT)
        if (original.count(GEOMETRY_CONTEXT_SLOT) != 1 or len(mappings) > len(GEOMETRY_CONTEXT_SLOT)
                or not EXTENT[1] <= start < stop <= offset):
            raise ValueError("Expected intact generated context comments before the sensor-type declaration")
        revised = revised[:start] + mappings.ljust(len(GEOMETRY_CONTEXT_SLOT)) + revised[stop:]
        added.extend(exact_geometry)
        edits.append(geometry_properties(source))
    verify_additions(original, revised, added)
    edits.append((CONTEXT_PATH, original, revised, EXTENT, geometry))
    shutil.copyfile(source, final)
    for _path, original, revised, extent, _geometry in edits:
        FP["REPLACE"](source, final, original, revised, extent)
    with source.open("rb") as stream:
        stream.seek(core)
        old_tail = stream.read()
    tail = FP["INTEGRITY"]["integrity_tail"](FP["AVB"], FP["MAKE_TAIL"], final, old_tail)
    with final.open("r+b") as stream:
        stream.seek(core)
        stream.write(tail)
    FP["audit"](source, final, edits)

    def verify_ranges(ranges, _positions, block):
        if block != 4096:
            raise ValueError("Unexpected recovery block size")
        allowed = [set(range(extent[4] // block, extent[5] // block)) for _, _, _, extent, _ in edits]
        changed = {index for first, stop in ranges for index in range(first, min(stop, core // block))}
        if (not all(changed & extent for extent in allowed) or not changed <= set.union(*allowed)
                or not any(stop * block > core for _, stop in ranges)):
            raise ValueError("Recovery transfer differs from the verified properties and AVB tree")

    receipt = {"source": SYSTEM_EXT_SOURCE, "target": FP["DIGEST"](final), "size": size,
               "property_context_path": CONTEXT_PATH, "old_label": OLD, "new_label": NEW,
               "exact_contexts": [line.decode() for line in added],
               "changed_extents": [extent for _, _, _, extent, _ in edits]}
    if include_geometry:
        receipt["geometry"] = {
            "property_defaults": GEOMETRY_PROPS, "physical_display_pixels": [1440, 3200],
            "stable_width_pixels": 1272, "expected_center_pixels": [720, 2400],
            "expected_icon_diameter_pixels": 300, "alternate_display_mode_verified": False,
        }
    return receipt, verify_ranges


def package(updater, source, image, output, receipt, validate, partition, companions, *, geometry=False):
    mounts = FP["MOUNTS"] if partition == "system_ext" else AUDIO["MOUNTS"]

    def guard(before, after):
        return PROFILE["guard"](before, after, receipt["size"], companions,
                                partition=partition, mount_pattern=mounts,
                                description="RC9 fingerprint property visibility",
                                physical_companions=FP["PHYSICAL"])

    label = f"fingerprint-visibility-{partition.replace('_', '-')}"
    if geometry:
        label = "fingerprint-visibility-geometry-system-ext"
    PACKAGE["build_pair"](
        updater, source, image, output, partition=partition, label=label,
        mount_pattern=mounts, expected_hashes=(receipt["source"], receipt["target"]),
        image_bytes=receipt["size"], validate_delta=validate, guard_factory=guard,
        companion_hashes=companions, include_preflight=True, reproducible=True,
    )
    receipt["required_companion_sha256"] = companions


def build(odm, system_ext, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory")
    with tempfile.TemporaryDirectory(prefix="rc9-fingerprint-visibility-", dir=output.parent) as directory:
        scratch = Path(directory)
        staged = scratch / "verified"
        staged.mkdir()
        odm_image, system_ext_image = staged / "odm.img", staged / "system_ext.img"
        system_ext_receipt, system_ext_validate = stage_system_ext(system_ext, system_ext_image)
        print(f"Verified System Ext property mapping {system_ext_receipt['target']}", flush=True)
        odm_receipt, odm_validate = stage_odm(odm, odm_image, scratch)
        if odm_receipt["target"] != ODM_TARGET:
            raise ValueError("Strict policy compilation did not reproduce the independently verified ODM")
        print(f"Verified dedicated fingerprint property policy {odm_receipt['target']}", flush=True)
        package(updater, odm, odm_image, staged, odm_receipt, odm_validate,
                "odm", {**COMPANIONS, "system_ext": SYSTEM_EXT_SOURCE})
        package(updater, system_ext, system_ext_image, staged, system_ext_receipt, system_ext_validate,
                "system_ext", {**COMPANIONS, "odm": odm_receipt["target"]})
        receipt = {"odm": odm_receipt, "system_ext": system_ext_receipt,
                   "install_order": ["odm", "system_ext"], "rollback_order": ["system_ext", "odm"],
                   "biometric_callbacks_changed": False, "handset_execution_verified": False}
        (staged / "fingerprint-visibility-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)


def build_geometry(verified_odm, system_ext, updater, output):
    AUDIO["check_digest"](verified_odm, ODM_TARGET)
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory")
    with tempfile.TemporaryDirectory(prefix="rc9-fingerprint-geometry-", dir=output.parent) as directory:
        staged = Path(directory) / "verified"
        staged.mkdir()
        image = staged / "system_ext.img"
        receipt, validate = stage_system_ext(system_ext, image, include_geometry=True)
        print(f"Verified System Ext sensor type and geometry {receipt['target']}", flush=True)
        package(updater, system_ext, image, staged, receipt, validate, "system_ext",
                {**COMPANIONS, "odm": ODM_TARGET}, geometry=True)
        receipt["biometric_callbacks_changed"] = False
        receipt["handset_execution_verified"] = False
        (staged / "fingerprint-geometry-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--odm", type=Path)
    mode.add_argument("--verified-odm", type=Path)
    for argument in ("system-ext", "updater", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    arguments = vars(parser.parse_args())
    if arguments["verified_odm"] is None:
        del arguments["verified_odm"]
        build(**arguments)
    else:
        del arguments["odm"]
        build_geometry(**arguments)
