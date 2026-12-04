#!/usr/bin/env python3
"""Build and verify SM-G998B CameraUnit compatibility JARs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/apktool.jar")
SOURCE_SHA = "e1354cb85f6157cf5f094c2617f2e87c2936c5b4f5f40758581fb8878b276215"
PHOTO_ONLY_SHA = "5318df1c6c19285418fff4c0efa39e516c025a4c6f02fd514036c13151d0eb34"
HELPER = Path("com/oplus/ocs/camera/producer/info/CameraCharacteristicsHelper.smali")
HELPER_TYPE = "Lcom/oplus/ocs/camera/producer/info/CameraCharacteristicsHelper;"
DEVICE_INFO = Path("com/oplus/ocs/camera/producer/info/CameraDeviceInfoImpl.smali")
DEVICE_INFO_TYPE = "Lcom/oplus/ocs/camera/producer/info/CameraDeviceInfoImpl;"
PREVIEW_METHOD = ".method public getSupportPreviewSize(I)Ljava/util/List;"
PREVIEW_NULL_BRANCH = f"""    iget-object p1, p0, {DEVICE_INFO_TYPE}->mDefaultPreviewConfigSizes:Ljava/util/List;

    const/4 v0, 0x0

    if-eqz p1, :cond_59
"""
EMPTY_PREVIEW_GUARD = """    invoke-interface {p1}, Ljava/util/List;->isEmpty()Z

    move-result v2

    if-nez v2, :cond_59

"""
WRAPPER = "Lcom/oplus/ocs/camera/producer/info/CameraCharacteristicsWrapper;"
EXISTING = "    :cond_87\n    move v10, v11\n\n    .line 122"
REPLACEMENT = f"""    :cond_87
    invoke-static {{v7, v8}}, {HELPER_TYPE}->getP3sPrimaryCameraRole(Ljava/lang/String;{WRAPPER})I

    move-result v10

    .line 122"""
FALLBACK = f"""
.method private static getP3sPrimaryCameraRole(Ljava/lang/String;{WRAPPER})I
    .registers 5

    const-string v0, "0"

    invoke-virtual {{v0, p0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :check_front

    const/4 v0, 0x1

    const/4 v1, 0x0

    goto :read_facing

    :check_front
    const-string v0, "1"

    invoke-virtual {{v0, p0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :unknown

    const/4 v0, 0x0

    const/4 v1, 0x1

    :read_facing
    sget-object v2, Landroid/hardware/camera2/CameraCharacteristics;->LENS_FACING:Landroid/hardware/camera2/CameraCharacteristics$Key;

    invoke-virtual {{p1, v2}}, {WRAPPER}->get(Landroid/hardware/camera2/CameraCharacteristics$Key;)Ljava/lang/Object;

    move-result-object v2

    instance-of p0, v2, Ljava/lang/Integer;

    if-eqz p0, :unknown

    check-cast v2, Ljava/lang/Integer;

    invoke-virtual {{v2}}, Ljava/lang/Integer;->intValue()I

    move-result v2

    if-ne v0, v2, :unknown

    return v1

    :unknown
    const/4 v0, -0x1

    return v0
.end method
"""


def digest(data):
    return sha256(data).hexdigest()


def dex_tool(tool, action, *args):
    subprocess.run(["java", "-cp", TOOLS, f"com.android.tools.smali.{tool}.Main", action,
                    "--api", "28", *args], check=True)


def edit_class(original):
    if (original.count(EXISTING) != 1 or "->KEY_CUSTOM_CAMERA_TYPE:" not in original
            or "getP3sPrimaryCameraRole" in original):
        raise ValueError("The exact CameraUnit role selection path differs")
    return original.replace(EXISTING, REPLACEMENT) + FALLBACK


def edit_preview_method(original):
    start = original.index(PREVIEW_METHOD)
    end = original.index(".end method", start)
    method = original[start:end]
    if (method.count(PREVIEW_NULL_BRANCH) != 1 or "->isEmpty()Z" in method
            or "->getOutputSizes(Ljava/lang/Class;)[Landroid/util/Size;" not in method):
        raise ValueError("The exact CameraUnit preview size selection path differs")
    guarded = method.replace(PREVIEW_NULL_BRANCH, PREVIEW_NULL_BRANCH + "\n" + EMPTY_PREVIEW_GUARD)
    return original[:start] + guarded + original[end:]


def verify_preview_class(original, actual):
    methods = r"(?ms)^\.method [^\n]+\n.*?^\.end method$"
    before = {method.splitlines()[0]: method for method in re.findall(methods, original)}
    after = {method.splitlines()[0]: method for method in re.findall(methods, actual)}
    changed = {name for name, method in before.items() if method != after.get(name)}
    if before.keys() != after.keys() or changed != {PREVIEW_METHOD}:
        raise ValueError("The rebuilt CameraUnit SDK changed an unrelated method")
    method = after[PREVIEW_METHOD]
    guard = (r"if-eqz p1, (:\w+)\n\s+invoke-interface \{p1\}, Ljava/util/List;->isEmpty\(\)Z"
             r"\n\s+move-result v2\n\s+if-nez v2, \1\n\s+\.line 193"
             r"\n\s+invoke-interface \{p1, v0\}, Ljava/util/List;->get\(I\)")
    branch = re.search(guard, method)
    if (not branch or f"{branch[1]}\n    iput-object v1, p0" not in method
            or "->getOutputSizes(Ljava/lang/Class;)[Landroid/util/Size;" not in method):
        raise ValueError("The rebuilt preview guard does not reuse the existing no-cap path")


def inventory(root):
    # Smali omits trailing explicit VM defaults when writing static values.
    defaults = rb"(?m)^(\.field [^\n=]*\bstatic\b[^\n=]*?)(:Z = false|:(?:\[+\S+|L\S+;) = null)$"
    return {item.relative_to(root): digest(re.sub(defaults, lambda m: m[1] + m[2].split(b" = ")[0],
                                                  item.read_bytes()))
            for item in root.rglob("*.smali")}


def stage(source, output, preview_size_fallback=False):
    source_sha = PHOTO_ONLY_SHA if preview_size_fallback else SOURCE_SHA
    target_class = DEVICE_INFO if preview_size_fallback else HELPER
    if not output.is_dir() or not source.is_file() or digest(source.read_bytes()) != source_sha:
        raise ValueError("Expected the exact RC9 CameraUnit SDK JAR and an existing output directory")
    result = output / source.name
    receipt = output / ("preview-size-sdk-receipt.json" if preview_size_fallback else "photo-only-sdk-receipt.json")
    if result.exists() or receipt.exists():
        raise FileExistsError("Choose unused SDK output paths")

    with tempfile.TemporaryDirectory(prefix="rc9-photo-sdk-") as scratch:
        work = Path(scratch)
        before, after = work / "before.dex", work / "after.dex"
        smali, check = work / "original", work / "checked"
        with zipfile.ZipFile(source) as archive:
            before.write_bytes(archive.read("classes.dex"))
        if before.read_bytes()[:8] != b"dex\n039\0":
            raise ValueError("Unexpected SDK DEX format")

        dex_tool("baksmali", "disassemble", "-j", "8", "-o", smali, before)
        baseline = inventory(smali)
        target = smali / target_class
        original = target.read_text()
        target.write_text(edit_preview_method(original) if preview_size_fallback else edit_class(original))
        dex_tool("smali", "assemble", "-j", "8", "-o", after, smali)
        if after.read_bytes()[:8] != b"dex\n039\0":
            raise ValueError("The reassembled DEX format differs")
        dex_tool("baksmali", "disassemble", "-j", "8", "-o", check, after)
        verified = inventory(check)
        changed_classes = {name for name in baseline if baseline[name] != verified.get(name)}
        if baseline.keys() != verified.keys() or changed_classes != {target_class}:
            unexpected = sorted(changed_classes - {target_class})
            raise ValueError(f"Unexpected SDK DEX changes in {len(unexpected)} classes: {unexpected[:5]}")
        actual = (check / target_class).read_text()
        if preview_size_fallback:
            verify_preview_class(original, actual)
        elif (actual.count("->getP3sPrimaryCameraRole(") != 1
              or actual.count(".method private static getP3sPrimaryCameraRole(") != 1
              or "->LENS_FACING:" not in actual or "->KEY_CUSTOM_CAMERA_TYPE:" not in actual):
            raise ValueError("The reassembled SDK does not contain the exact lens role fallback")

        candidate = work / source.name
        updated_dex = after.read_bytes()
        with zipfile.ZipFile(source) as archive, zipfile.ZipFile(candidate, "x") as rebuilt:
            rebuilt.comment = archive.comment
            for entry in archive.infolist():
                rebuilt.writestr(entry, updated_dex if entry.filename == "classes.dex" else archive.read(entry))
        with zipfile.ZipFile(source) as archive, zipfile.ZipFile(candidate) as rebuilt:
            if archive.namelist() != rebuilt.namelist() or rebuilt.testzip() is not None:
                raise ValueError("The rebuilt SDK JAR is invalid")
            changed = {name for name in archive.namelist() if archive.read(name) != rebuilt.read(name)}
            if changed != {"classes.dex"}:
                raise ValueError("The SDK JAR has an unrelated payload change")
        result.write_bytes(candidate.read_bytes())
        change = ({"only_changed_class": DEVICE_INFO_TYPE, "only_changed_method": PREVIEW_METHOD,
                   "empty_preview_list_uses_camera2_sizes": True}
                  if preview_size_fallback else
                  {"only_changed_class": HELPER_TYPE, "requires_absent_donor_role_metadata": True,
                   "requires_matching_standard_lens_facing": {"0": "BACK", "1": "FRONT"}})
        receipt.write_text(json.dumps({
            "model": "SM-G998B", "source_sdk_sha256": source_sha,
            "sdk_sha256": digest(result.read_bytes()), "original_dex_sha256": digest(before.read_bytes()),
            "dex_sha256": digest(updated_dex), "classes_verified": len(baseline),
            **change,
            "camera_authentication_changed": False, "synthetic_vendor_tags_added": False,
            "handset_execution_verified": False,
        }, indent=2) + "\n")
        print(receipt.read_text(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--preview-size-fallback", action="store_true")
    stage(**vars(parser.parse_args()))
