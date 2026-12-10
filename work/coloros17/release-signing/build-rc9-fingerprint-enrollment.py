#!/usr/bin/env python3
"""Stage and sign RC9 fingerprint enrollment repairs on the installed SM-G998B System."""

import argparse
import copy
import difflib
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
SOURCE_SYSTEM = "3d6007a1fa7fa0329adfa0efa10aa5ab9cd830fb7c6059e5c0f2d4c92bd257ab"
SOURCE_SERVICES = "016c7b843d52c69531f4713361076b40228f2fe49d0404f76e2bd4f5c7483306"
SOURCE_METADATA = "e78b895086919eea131992586c6451c30b302bc62492c617ef300937da7bd9f8"
SOURCE_TELEPHONY = "e9a3972b13dc62ffa4d48e011554803f654aad02c9c9ce219eb2821cbb05759f"
COMPANIONS = {
    "vendor": "17f87867e6106f43493901d502d86567587513027e1127e33acbb98a86f61255",
    "odm": "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f",
    "system_ext": "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
    "product": "a028b62b31d38cdf4a067efe80ff0cce131d691927e49f1462ef7249a8da027d",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}
JAR = Path("system/framework/services.jar")
METADATA = JAR.with_suffix(".jar.fsv_meta")
RECEIPT = "fingerprint-enrollment-dex-receipt.json"
LABEL = "fingerprint-enrollment"
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"
FIELD = re.compile(r"(?m)^\.field [^\n]+$")
UNREACHABLE_PAYLOAD_ALIGNMENT = re.compile(
    r"(?m)(^    (?:return(?:-void|-object|-wide)?|throw|goto(?:/16|/32)?)(?: [^\n]+)?\n)"
    r"    nop\n(?=(?:    :label_\d+\n)+    \.(?:packed-switch|sparse-switch|array-data)\b)"
)


def class_definitions(payload):
    _, strings = struct.unpack_from("<II", payload, 56)
    _, types = struct.unpack_from("<II", payload, 64)
    count, classes = struct.unpack_from("<II", payload, 96)
    for offset in range(classes, classes + 32 * count, 32):
        (type_index,) = struct.unpack_from("<I", payload, offset)
        (string_index,) = struct.unpack_from("<I", payload, types + 4 * type_index)
        (descriptor_offset,) = struct.unpack_from("<I", payload, strings + 4 * string_index)
        while payload[descriptor_offset] & 128:
            descriptor_offset += 1
        descriptor_offset += 1
        descriptor = payload[descriptor_offset:payload.index(0, descriptor_offset)]
        yield descriptor[1:-1] + b".smali"


def differing_keys(before, after):
    return {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}


def class_parts(source, helpers):
    source = re.sub(r"(?m)^[ \t]*#[^\n]*\n", "", source)
    methods = {header.split()[-1]: method for header, method in helpers["methods"](source).items()}
    fields = {line.split(" = ", 1)[0].split()[-1]: line for line in FIELD.findall(source)}
    declarations = FIELD.sub("", helpers["METHOD"].sub("", source))
    declarations = tuple(line for line in declarations.splitlines() if line.strip())
    return methods, fields, declarations


def verify_patch(original, edited, expected_methods, expected_fields, helpers):
    before_methods, before_fields, before_class = class_parts(original, helpers)
    after_methods, after_fields, after_class = class_parts(edited, helpers)
    if before_class != after_class or not before_methods.keys() <= after_methods.keys():
        raise ValueError("A patch modified unrelated class declarations or removed a method")
    if differing_keys(before_methods, after_methods) != set(expected_methods):
        raise ValueError(f"Unexpected method delta: {sorted(differing_keys(before_methods, after_methods))}")
    if (after_fields.keys() - before_fields.keys() != set(expected_fields)
            or differing_keys(before_fields, after_fields) != set(expected_fields)):
        raise ValueError(f"Unexpected field delta: {sorted(differing_keys(before_fields, after_fields))}")


def load_plugins(paths):
    plugins = [runpy.run_path(str(path)) for path in paths]
    for plugin in plugins:
        for name in (*plugin["PATCHES"], *plugin.get("ADDITIONS", ())):
            if not re.fullmatch(r"com/android/server/biometrics/[A-Za-z0-9_/$]+\.smali", name):
                raise ValueError(f"Unexpected path outside server biometrics: {name}")
        if set(plugin.get("FIELDS", {})) - plugin["PATCHES"].keys():
            raise ValueError("A field addition must correspond to a declared class patch")
    return plugins


def find_targets(archive, helpers, targets):
    entries = {}
    encoded = {name.encode(): name for name in targets}
    missing = set(targets)
    for item in archive.infolist():
        if not helpers["DEX_NAME"].fullmatch(item.filename):
            continue
        definitions = set(class_definitions(archive.read(item)))
        selected = {encoded[name] for name in definitions & encoded.keys()}
        if not selected:
            continue
        if not selected <= missing:
            raise ValueError("A fingerprint class is defined in multiple DEX entries")
        missing -= selected
        entries[item.filename] = selected
    if missing:
        raise ValueError(f"Fingerprint classes were absent from services.jar: {sorted(missing)}")
    return entries


def inventory(directory, helpers):
    return {path.relative_to(directory).as_posix(): sha256(normalized_class(path, helpers).encode()).hexdigest()
            for path in directory.rglob("*.smali")}


def normalized_class(path, helpers):
    # Array and switch payload locations must be even code-unit addresses. A
    # preceding terminal opcode makes this unlabeled alignment slot unreachable.
    return UNREACHABLE_PAYLOAD_ALIGNMENT.sub(r"\1", helpers["class_text"](path))


def apply_plugins(smali, selected, plugins, helpers, scratch):
    added = set()
    for index, plugin in enumerate(plugins):
        matching = selected & plugin["PATCHES"].keys()
        if not matching:
            continue
        for name in sorted(matching):
            path = smali / name
            original = path.read_text(encoding="utf-8")
            edited = plugin["patch"](name, original)
            try:
                verify_patch(original, edited, plugin["PATCHES"][name], plugin.get("FIELDS", {}).get(name, ()), helpers)
            except ValueError as error:
                raise ValueError(f"{name}: {error}") from error
            path.write_text(edited, encoding="utf-8")
        if plugin.get("ADDITIONS"):
            if matching != set(plugin["PATCHES"]):
                raise ValueError("The helper additions must share the DEX with their patched classes")
            directory = scratch / f"plugin-{index}"
            directory.mkdir()
            additions = plugin["build_additions"](directory, TOOLS / "apktool.jar")
            if set(additions) != set(plugin["ADDITIONS"]):
                raise ValueError(f"Unexpected biometric helper classes: {sorted(additions)}")
            for name, text in additions.items():
                path = smali / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("x", encoding="utf-8") as destination:
                    destination.write(text)
            added.update(additions)
    return added


def rebuild_dex(original, selected, plugins, helpers, scratch):
    helpers["verify_dex"](original)
    java = ["java", "-cp", str(TOOLS / "apktool.jar")]
    disassemble = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "8"]
    assemble = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "8"]
    source, rebuilt = scratch / "before.dex", scratch / "after.dex"
    smali, checked = scratch / "original", scratch / "checked"
    source.write_bytes(original)
    subprocess.run([*disassemble, "-o", smali, source], check=True)
    before = inventory(smali, helpers)
    added = apply_plugins(smali, selected, plugins, helpers, scratch)
    intended = inventory(smali, helpers)
    subprocess.run([*assemble, "-o", rebuilt, smali], check=True)
    payload = rebuilt.read_bytes()
    helpers["verify_dex"](payload)
    if payload[:8] != original[:8] or payload[8:12] == original[8:12]:
        raise ValueError("The services DEX version changed or ART's DEX checksum stayed stale")
    subprocess.run([*disassemble, "-o", checked, rebuilt], check=True)
    after = inventory(checked, helpers)
    if after.keys() != before.keys() | added:
        raise ValueError(f"Unexpected services DEX class inventory: {sorted(after.keys() ^ (before.keys() | added))[:20]}")
    changed = differing_keys(before, after)
    if not selected | added <= changed:
        raise ValueError(f"Expected enrollment classes did not change: {sorted((selected | added) - changed)}")
    for name in sorted(changed - (selected | added)):
        left, right = (normalized_class(path / name, helpers) for path in (smali, checked))
        detail = list(difflib.unified_diff(left.splitlines(), right.splitlines(), n=2))[:30]
        raise ValueError(f"An unrelated DEX class changed: {name}\n" + "\n".join(detail))
    unexpected = differing_keys(intended, after)
    for name in sorted(unexpected):
        if name in selected | added:
            left, right = (class_parts(normalized_class(path / name, helpers), helpers) for path in (smali, checked))
            mismatch = differing_keys(left[0], right[0])
            if mismatch:
                method = min(mismatch)
                left, right = (view[0].get(method, "") for view in (left, right))
            elif left[:2] == right[:2]:
                left, right = ("\n".join(view[2]) for view in (left, right))
        else:
            left, right = (normalized_class(path / name, helpers) for path in (smali, checked))
        if left != right:
            detail = list(difflib.unified_diff(str(left).splitlines(), str(right).splitlines(), n=2))[:30]
            raise ValueError(f"{name}: services DEX round trip changed content\n" + "\n".join(detail))
    return payload, len(before) - len(selected), added


def rebuild_jar(original, target, modules, helpers, scratch):
    plugins = load_plugins(modules)
    classes = {name for plugin in plugins for name in plugin["PATCHES"]}
    with ZipFile(original) as archive:
        if archive.testzip() or len(set(archive.namelist())) != len(archive.namelist()):
            raise ValueError("Unexpected services.jar archive contents")
        if any(re.fullmatch(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)", name, re.I) for name in archive.namelist()):
            raise ValueError("services.jar contains a JAR signature that this builder cannot preserve")
        targets = find_targets(archive, helpers, classes)
        replacements = {}
        details = {}
        for entry, selected in targets.items():
            directory = scratch / entry
            directory.mkdir()
            payload, count, added = rebuild_dex(archive.read(entry), selected, plugins, helpers, directory)
            replacements[entry] = payload
            methods = {name: sorted({method for plugin in plugins for method in plugin["PATCHES"].get(name, ())})
                       for name in sorted(selected)}
            details[entry] = {"changed_methods": methods, "added_classes": sorted(added), "unrelated_classes": count}
            print(f"Verified {entry}: {count} unchanged classes, {len(selected)} changed, {len(added)} added", flush=True)
        write_jar(archive, target, replacements, details, helpers)
    return details


def write_jar(archive, target, replacements, details, helpers):
    with ZipFile(target, "x") as rebuilt:
        rebuilt.comment = archive.comment
        for item in archive.infolist():
            data = replacements[item.filename] if item.filename in replacements else archive.read(item)
            entry = copy.copy(item)
            original_offset, local_extra = zip_local_data(archive.fp, item)
            if item.compress_type == ZIP_STORED and original_offset % 4 == 0:
                next_offset = rebuilt.fp.tell() + 30 + len(item.filename.encode("utf-8")) + len(local_extra)
                padding = -next_offset % 4
                if padding:
                    local_extra += struct.pack("<HH", 0xD935, padding) + b"\0" * padding
            entry.extra = local_extra
            rebuilt.writestr(entry, data)
            entry.extra = item.extra  # zipalign's local padding does not belong in the central directory.
    with ZipFile(target) as rebuilt:
        if rebuilt.testzip() or rebuilt.namelist() != archive.namelist() or any(
            rebuilt.read(name) != (replacements[name] if name in replacements else archive.read(name))
            for name in archive.namelist()
        ):
            raise ValueError("Rebuilt services.jar differs beyond the verified DEX entries")
        for name, detail in details.items():
            before, after = archive.getinfo(name), rebuilt.getinfo(name)
            if before.CRC == after.CRC:
                raise ValueError("ART must invalidate the prior OAT ZIP entry checksum")
            detail["source_art_zip_crc"] = f"{before.CRC:08x}"
            detail["updated_art_zip_crc"] = f"{after.CRC:08x}"
        for name in archive.namelist():
            before, after = archive.getinfo(name), rebuilt.getinfo(name)
            if before.compress_type == ZIP_STORED and helpers["DEX_NAME"].fullmatch(name):
                original_offset, _ = zip_local_data(archive.fp, before)
                rebuilt_offset, _ = zip_local_data(rebuilt.fp, after)
                if original_offset % 4 == 0 and rebuilt_offset % 4 != 0:
                    raise ValueError(f"Stored DEX {name} lost four-byte alignment")


def zip_local_data(stream, entry):
    stream.seek(entry.header_offset + 26)
    name_bytes, extra_bytes = struct.unpack("<HH", stream.read(4))
    stream.seek(name_bytes, 1)
    return entry.header_offset + 30 + name_bytes + extra_bytes, stream.read(extra_bytes)


def stage(source, output, modules):
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    fs = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    if dex["sha256"](source) != SOURCE_SYSTEM:
        raise ValueError("Unexpected SM-G998B RC9 System")
    with (tempfile.TemporaryDirectory(prefix="rc9-enrollment-dex-", dir="/var/tmp") as folder,
          tempfile.TemporaryDirectory(prefix="rc9-enrollment-stage-", dir=output.parent) as publication):
        scratch = Path(folder)
        release = Path(publication) / "verified"
        release.mkdir()
        original = scratch / JAR.name
        edited = release / JAR.name
        original.write_bytes(subprocess.check_output([TOOLS / "dump.erofs", "--cat", f"--path=/{JAR}", source]))
        if dex["sha256"](original) != SOURCE_SERVICES:
            raise ValueError("Unexpected live services.jar")
        details = rebuild_jar(original, edited, modules, dex, scratch)
        data = edited.read_bytes()
        metadata = fs["verity_metadata"](data)
        (release / METADATA.name).write_bytes(metadata)

        def prepare_replacements(system):
            previous = (system / JAR).read_bytes()
            integrity = (system / METADATA).read_bytes()
            if (sha256(previous).hexdigest() != SOURCE_SERVICES or sha256(integrity).hexdigest() != SOURCE_METADATA
                    or fs["verity_metadata"](previous) != integrity):
                raise ValueError("Source services.jar and its fs-verity metadata must reproduce the live hashes")
            return {JAR: data, METADATA: metadata}

        fs["stage"](source, None, release / "system.img", prepare_replacements=prepare_replacements,
                    source_sha256=SOURCE_SYSTEM, source_telephony_sha256=SOURCE_TELEPHONY)
        (release / RECEIPT).write_text(json.dumps({
            "source_services_sha256": SOURCE_SERVICES, "source_fsverity_sha256": SOURCE_METADATA,
            "services_sha256": sha256(data).hexdigest(), "fsverity_sha256": sha256(metadata).hexdigest(),
            "modules": {module.name: dex["sha256"](module) for module in modules}, "dex_entries": details,
            "only_changed_paths": [str(JAR), str(METADATA)], "same_dex_version": True,
            "changed_dex_checksum": True, "source_telephony_preserved": True, "handset_execution_verified": False,
        }, indent=2) + "\n", encoding="utf-8")
        release.rename(output)


def package(source, staged, updater, output):
    fs = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    verify = runpy.run_path(str(HERE / "package-rc9-default-initial-attach.py"))["verify_receipt"]
    profile = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    current = runpy.run_path(str(HERE / "build-rc9-consolidated-a2dp.py"))["IMAGES"]
    pack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    receipt = verify(staged / "system-receipt.json", {
        "model": "SM-G998B", "source_sha256": SOURCE_SYSTEM, "image_bytes": fs["IMAGE_BYTES"],
        "only_changed_files": [str(JAR), str(METADATA)], "jar_sha256": SOURCE_TELEPHONY,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False, "telephony_files_preserved": True,
    })
    verification = verify(staged / RECEIPT, {
        "source_services_sha256": SOURCE_SERVICES, "source_fsverity_sha256": SOURCE_METADATA,
        "only_changed_paths": [str(JAR), str(METADATA)], "same_dex_version": True,
        "changed_dex_checksum": True, "source_telephony_preserved": True,
    })
    candidate = staged / "system.img"
    for path, key in ((JAR, "services_sha256"), (METADATA, "fsverity_sha256")):
        content = subprocess.check_output([TOOLS / "dump.erofs", "--cat", f"--path=/{path}", candidate])
        if sha256(content).hexdigest() != verification[key] or fs["digest"](staged / path.name) != verification[key]:
            raise ValueError(f"Staged enrollment file integrity failed: {path.name}")
    total, core = fs["IMAGE_BYTES"], fs["CORE_BYTES"]
    physical = dict(profile["PHYSICAL_COMPANIONS"], vendor_boot=current["vendor_boot"][1])

    def validate_delta(ranges, _positions, block):
        if block != fs["BLOCK"] or not any(start * block < core for start, _ in ranges) or not any(
            end * block > core for _, end in ranges
        ):
            raise ValueError("The enrollment update must change EROFS and its hashtree")

    with tempfile.TemporaryDirectory(prefix="rc9-enrollment-sign-", dir=output.parent) as directory:
        release = Path(directory) / "verified"
        release.mkdir()
        pack["build_pair"](
            updater, source, candidate, release, partition="system", label=LABEL,
            mount_pattern=MOUNTS, expected_hashes=(SOURCE_SYSTEM, receipt["system_sha256"]), image_bytes=total,
            validate_delta=validate_delta, companion_hashes=COMPANIONS, include_preflight=True,
            reproducible=True, guard_factory=lambda before, after: profile["STAGE"]["PROFILES"]["guard"](
                before, after, total, COMPANIONS, partition="system", mount_pattern=MOUNTS,
                description="RC9 fingerprint enrollment", physical_companions=physical),
        )
        release.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("stage", "package"):
        command = commands.add_parser(name)
        for argument in ("source", "output"):
            command.add_argument(f"--{argument}", type=Path, required=True)
        if name == "stage":
            command.add_argument("--modules", nargs="+", type=Path, required=True)
        else:
            for argument in ("staged", "updater"):
                command.add_argument(f"--{argument}", type=Path, required=True)
    args = vars(cli.parse_args())
    action = args.pop("action")
    output = args["output"]
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        cli.error("use a new output directory")
    (stage if action == "stage" else package)(**args)
