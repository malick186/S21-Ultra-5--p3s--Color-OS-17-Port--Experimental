#!/usr/bin/env python3
"""Preserve caller defaults when the RC9 Qualcomm perf-property JNI is missing."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
APKTOOL = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/apktool.jar")
SOURCE_SYSTEM = "5be4b431cd313fad783493252bc39e974eca6e5d5d284fd3ed6b53b97903bc18"
SOURCE_TELEPHONY = "997b7a2791e9f72b0fbd450927c2403f3e2424347f401131d0a29697a651525e"
SOURCE_JAR = "5bc663277f82a71c299b880f20a375eb464e641ad22223b18e3e523749ec3e56"
SOURCE_VERITY = "beb9a536cc32edbd073a3e3cbd501922568cb084c655d2dd0347d85e528f1f77"
JAR = Path("system/framework/QPerformance.jar")
VERITY = JAR.with_suffix(".jar.fsv_meta")
PERFORMANCE = Path("com/qualcomm/qti/Performance.smali")
METHOD = ".method public blacklist perfGetProp(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
HINT_METHOD = ".method public blacklist perfHint(ILjava/lang/String;II)I"
CALL = """    .line 564
    invoke-direct {p0, p1, p2}, Lcom/qualcomm/qti/Performance;->native_perf_get_prop(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    return-object v0
"""
GUARDED_CALL = """    .line 564
    :qperformance_prop_start
    invoke-direct {p0, p1, p2}, Lcom/qualcomm/qti/Performance;->native_perf_get_prop(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0
    :qperformance_prop_end
    .catch Ljava/lang/UnsatisfiedLinkError; {:qperformance_prop_start .. :qperformance_prop_end} :qperformance_prop_unavailable

    return-object v0

    :qperformance_prop_unavailable
    move-exception v0

    return-object p2
"""
HINT_CALL = """    .line 341
    invoke-direct {p0, p1, p2, p3, p4}, Lcom/qualcomm/qti/Performance;->native_perf_hint(ILjava/lang/String;II)I

    move-result v0
"""
GUARDED_HINT = """    .line 341
    :qperformance_hint_start
    invoke-direct {p0, p1, p2, p3, p4}, Lcom/qualcomm/qti/Performance;->native_perf_hint(ILjava/lang/String;II)I

    move-result v0
    :qperformance_hint_end
    .catch Ljava/lang/UnsatisfiedLinkError; {:qperformance_hint_start .. :qperformance_hint_end} :qperformance_hint_unavailable
"""
HINT_BINDER_FALLBACK = """    .line 343
    :cond_30
"""
HINT_HANDLER = """    :qperformance_hint_unavailable
    move-exception v0

    goto :cond_30

""" + HINT_BINDER_FALLBACK


def class_inventory(root, class_text):
    return {
        path.relative_to(root): hashlib.sha256(class_text(path).encode("utf-8")).hexdigest()
        for path in root.rglob("*.smali")
    }


def replace_method_body(text, name, replacements):
    start = text.index(name)
    end = text.index(".end method", start)
    body = text[start:end]
    if ".catch Ljava/lang/UnsatisfiedLinkError;" in body:
        raise ValueError(f"Unexpected existing JNI fallback in {name}")
    for before, after in replacements:
        if body.count(before) != 1:
            raise ValueError(f"The audited instructions differ in {name}")
        body = body.replace(before, after)
    return text[:start] + body + text[end:]


def patch_methods(source, methods, guard_hint):
    text = source.read_text(encoding="utf-8")
    patched = replace_method_body(text, METHOD, [(CALL, GUARDED_CALL)])
    expected = {METHOD}
    if guard_hint:
        patched = replace_method_body(patched, HINT_METHOD, [
            (HINT_CALL, GUARDED_HINT), (HINT_BINDER_FALLBACK, HINT_HANDLER),
        ])
        expected.add(HINT_METHOD)
    original_methods = methods(text)
    patched_methods = methods(patched)
    if original_methods.keys() != patched_methods.keys() or {
        name for name, method in original_methods.items() if method != patched_methods[name]
    } != expected:
        raise ValueError("Only the selected QPerformance JNI wrappers may change")
    source.write_text(patched, encoding="utf-8")


def prepare_jar(original, output, helpers, guard_hint):
    if helpers["sha256"](original) != SOURCE_JAR:
        raise ValueError("Input QPerformance differs from the active RC9 image")
    java = ["java", "-cp", str(APKTOOL)]
    baksmali = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "1"]
    smali = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "1"]
    with ZipFile(original) as archive, tempfile.TemporaryDirectory(prefix="rc9-qperformance-") as temp:
        dex_entry = "classes.dex"
        payload = archive.read(dex_entry)
        helpers["verify_dex"](payload)
        scratch = Path(temp)
        original_dex, new_dex = scratch / "before.dex", scratch / "after.dex"
        source, roundtrip = scratch / "source", scratch / "roundtrip"
        original_dex.write_bytes(payload)
        subprocess.run([*baksmali, "-o", source, original_dex], check=True)
        before = class_inventory(source, helpers["class_text"])
        patch_methods(source / PERFORMANCE, helpers["methods"], guard_hint)
        after = class_inventory(source, helpers["class_text"])
        if before.keys() != after.keys() or {path for path in before if before[path] != after[path]} != {PERFORMANCE}:
            raise ValueError("Only the Performance class may change")
        subprocess.run([*smali, "-o", new_dex, *sorted(source.rglob("*.smali"))], check=True)
        rebuilt = new_dex.read_bytes()
        helpers["verify_dex"](rebuilt)
        if rebuilt[:8] != payload[:8]:
            raise ValueError("DEX format version changed")
        subprocess.run([*baksmali, "-o", roundtrip, new_dex], check=True)
        if class_inventory(roundtrip, helpers["class_text"]) != after:
            raise ValueError("The rebuilt method did not round-trip")
        with ZipFile(output, "x") as patched:
            patched.comment = archive.comment
            for member in archive.infolist():
                patched.writestr(copy.copy(member), rebuilt if member.filename == dex_entry else archive.read(member))
        with ZipFile(output) as patched:
            if patched.testzip() or patched.namelist() != archive.namelist():
                raise ValueError("The rebuilt QPerformance JAR failed ZIP verification")
            for name in patched.namelist():
                if patched.read(name) != (rebuilt if name == dex_entry else archive.read(name)):
                    raise ValueError(f"Unexpected QPerformance JAR member change: {name}")

    return {
        "source_qperformance_sha256": SOURCE_JAR,
        "patched_qperformance_sha256": helpers["sha256"](output),
        "changed_class": str(PERFORMANCE),
        "changed_method": METHOD,
        "additional_guarded_hint_method": HINT_METHOD if guard_hint else None,
        "unchanged_dex_classes": len(before) - 1,
        "dex_roundtrip_verified": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-system", required=True, type=Path)
    parser.add_argument("--source-qperformance", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--guard-hint", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir()

    jar_tools = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    image_tools = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    jar = args.output_dir / JAR.name
    receipt = prepare_jar(args.source_qperformance, jar, jar_tools, args.guard_hint)
    content = jar.read_bytes()
    verity = image_tools["verity_metadata"](content)
    (args.output_dir / VERITY.name).write_bytes(verity)
    receipt["source_qperformance_fsverity_sha256"] = SOURCE_VERITY
    receipt["source_fsverity_matches_current_jar"] = False
    receipt["patched_qperformance_fsverity_sha256"] = hashlib.sha256(verity).hexdigest()
    (args.output_dir / "qperformance-dex-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2), flush=True)

    def prepare_replacements(system):
        original = (system / JAR).read_bytes()
        original_verity = (system / VERITY).read_bytes()
        if (hashlib.sha256(original).hexdigest() != SOURCE_JAR
                or hashlib.sha256(original_verity).hexdigest() != SOURCE_VERITY):
            raise ValueError("The active System QPerformance JAR and sidecar must match")
        # The earlier game-launch patch retained the original donor sidecar.
        # Replace it with the tree calculated from this exact candidate JAR.
        return {JAR: content, VERITY: verity}

    image_tools["stage"](
        args.source_system, None, args.output_dir / "system.img", prepare_replacements=prepare_replacements,
        source_sha256=SOURCE_SYSTEM, source_telephony_sha256=SOURCE_TELEPHONY,
    )


if __name__ == "__main__":
    main()
