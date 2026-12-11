#!/usr/bin/env python3
"""Build the RC10 SMS startup fallback and owner-signed recovery packages."""

import argparse
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
SOURCE_IMAGE = "b7948e0e34ab8b6ad1ebadce12f3c5b21f8c9cb0c02bfa8c15dde5178dbb20ad"
SOURCE_JAR = "5d94dd457420078c7fe6faeeb11f964b45432707acfb83be6fc69328e6a9c384"
ODM = "bdaaf58296ad6f54ae10432bdabaa7c74ec1a192d2f0e7941caf79d15e730af8"
SMS_CLASS = Path("com/android/internal/telephony/SmsBroadcastUndelivered.smali")
JAVA = ["java", "-cp", "/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/apktool.jar"]


def edit(source):
    start = source.index(".method public static blacklist initialize(")
    end = source.index(".end method", start)
    method = source[start:end]
    anchor = "    if-eqz v1, :cond_43\n"
    if method.count(anchor) != 1 or "invoke-virtual {p1, p0}" not in method or "invoke-virtual {p2, p0}" not in method:
        raise ValueError("SMS startup flow differs from the audited build")
    if "->DEFAULT:Lcom/android/internal/telephony/IOplusSmsBroadcastUndelivered;" not in method:
        raise ValueError("Cannot verify the vendor placeholder register")
    method = method.replace(anchor, anchor + "\n    if-eq v1, v3, :cond_43\n")
    return source[:start] + method + source[end:]


def build(source, jar, updater, output):
    stage = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    dex_helpers = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    if stage["digest"](jar) != SOURCE_JAR:
        raise ValueError("Wrong live telephony JAR")
    inventory = runpy.run_path(str(HERE / "stage-rc9-default-call-completion.py"))["class_inventory"]
    disassemble = JAVA + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    assemble = JAVA + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    output.mkdir(exist_ok=False)
    patched = output / "telephony-common.jar"
    with tempfile.TemporaryDirectory(prefix="rc10-sms-startup-") as folder, ZipFile(jar) as baseline:
        tmp = Path(folder)
        entry, = [name for name in baseline.namelist() if dex_helpers["DEX_NAME"].fullmatch(name)
                  and b"success, no need to initialize SmsBroadcastUndelivered" in baseline.read(name)]
        raw, rebuilt = tmp / "original.dex", tmp / "rebuilt.dex"
        tree, roundtrip = tmp / "source", tmp / "roundtrip"
        raw.write_bytes(baseline.read(entry))
        dex_helpers["verify_dex"](raw.read_bytes())
        subprocess.run([*disassemble, "-o", tree, raw], check=True)
        normal = dex_helpers["class_text"]
        before = inventory(tree, normal)
        sms = tree / SMS_CLASS
        sms.write_text(edit(sms.read_text()))
        expected = inventory(tree, normal)
        if before.keys() != expected.keys() or {k for k in before if before[k] != expected[k]} != {SMS_CLASS}:
            raise ValueError("Unexpected changed DEX class")
        subprocess.run([*assemble, "-o", rebuilt, tree], check=True)
        blob = rebuilt.read_bytes()
        dex_helpers["verify_dex"](blob)
        if blob[:8] != raw.read_bytes()[:8]:
            raise ValueError("DEX version changed")
        subprocess.run([*disassemble, "-o", roundtrip, rebuilt], check=True)
        if inventory(roundtrip, normal) != expected:
            raise ValueError("DEX round trip changed the class inventory")
        with ZipFile(patched, "x") as result:
            result.comment = baseline.comment
            for item in baseline.infolist():
                result.writestr(copy.copy(item), blob if item.filename == entry else baseline.read(item))
        with ZipFile(patched) as result:
            if result.testzip() or result.namelist() != baseline.namelist():
                raise ValueError("JAR validation failed")

    jar_hash = stage["digest"](patched)
    stage["stage"](source, patched, output / "system.img", source_sha256=SOURCE_IMAGE,
                   source_telephony_sha256=SOURCE_JAR, expected_jar=jar_hash,
                   expected_verity=sha256(stage["verity_metadata"](patched.read_bytes())).hexdigest())
    mali = runpy.run_path(str(HERE / "build-rc10-mali-import.py"))
    companions = {name: digest for name, digest in mali["COMPANIONS"].items() if name != "system"}
    companions["odm"] = ODM
    companions["vendor"] = "8b13b03b5b41f5e08e61c5f3e1d75112bcf59edc2b183101b11b399c68472f99"
    delivery = runpy.run_path(str(HERE / "rc9-native-hardware/package.py"))
    delivery["package"](output, output / "twrp", sources={"system": source},
                        baseline={"system": SOURCE_IMAGE}, companions=companions,
                        updater_archive=updater, label="rc10-sms-startup", preflight=True)
    (output / "sms-startup-receipt.json").write_text(json.dumps({
        "telephony_jar_sha256": jar_hash,
        "system_sha256": stage["digest"](output / "system.img"),
        "modified_dex": entry,
        "changed_class": str(SMS_CLASS),
    }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "jar", "updater", "output"):
        parser.add_argument(name, type=Path)
    build(**vars(parser.parse_args()))
