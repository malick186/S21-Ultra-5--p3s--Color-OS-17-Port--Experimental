#!/usr/bin/env python3
"""Restore standard RC9 initial attach when the Oplus data feature is its no-op default."""

import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
EXPECTED_SYSTEM = "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f"
EXPECTED_JAR = "997b7a2791e9f72b0fbd450927c2403f3e2424347f401131d0a29697a651525e"
MANAGER = Path("com/android/internal/telephony/data/DataProfileManager.smali")
HOOK = MANAGER.with_name("IOplusDataProfileManager.smali")
HOOK_TYPE = "Lcom/android/internal/telephony/data/IOplusDataProfileManager;"
DEFAULT_CLASS = MANAGER.with_name("IOplusDataProfileManager$1.smali")
TRACKER = MANAGER.parent.parent / "GsmCdmaCallTracker.smali"
METHOD = ".method protected blacklist updateInitialAttachDataProfileAtModem(Z)V"
BRANCH = "    if-eqz v1, :cond_20\n"
IDENTITY_CHECK = (f"    sget-object v0, {HOOK_TYPE}->DEFAULT:{HOOK_TYPE}\n\n"
                  "    if-eq v1, v0, :cond_20\n")


def patch(source, extension, default, methods):
    if f".field public static final blacklist DEFAULT:{HOOK_TYPE}" not in extension:
        raise ValueError("Missing exact Oplus attach hook singleton")
    no_op = next((value for name, value in methods(extension).items()
                  if " doOemInitialOperations(" in name), "")
    body = no_op.rsplit(".end annotation", 1)[-1].split(".end method", 1)[0].strip()
    if body != "return-void" or " doOemInitialOperations(" in default:
        raise ValueError("The default Oplus initial attach hook is not the known no-op")
    start = source.index(METHOD)
    end = source.index(".end method", start)
    method = source[start:end]
    if (method.count(BRANCH) != 1 or IDENTITY_CHECK in method
            or f"{HOOK_TYPE}->doOemInitialOperations(" not in method
            or "Lcom/android/internal/telephony/data/DataServiceManager;->setInitialAttachApn(" not in method
            or "->getAllowedInitialAttachApnTypes()Ljava/util/List;" not in method):
        raise ValueError("The exact RC9 initial attach dispatch differs")
    return source[:start] + method.replace(BRANCH, BRANCH + "\n" + IDENTITY_CHECK) + source[end:]


def build(system, output):
    helper = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    if helper["sha256"](system) != EXPECTED_SYSTEM:
        raise ValueError("Source is not the exact live RC9 R3 System image")
    result = output / "telephony-common.jar"
    receipt = output / "telephony-initial-attach-dex-receipt.json"
    if not output.is_dir() or result.exists() or receipt.exists():
        raise ValueError("Choose an existing directory with unused output paths")
    java = ["java", "-cp", str(TOOLS / "apktool.jar")]
    baksmali = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "8"]
    smali = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "8"]
    inventory = helper["class_digests"]

    with tempfile.TemporaryDirectory(prefix="rc9-initial-attach-") as scratch:
        work = Path(scratch)
        source_jar = work / "telephony-common.jar"
        source_jar.write_bytes(subprocess.check_output([
            TOOLS / "dump.erofs", "--cat", "--path=/system/framework/telephony-common.jar", system,
        ]))
        if helper["sha256"](source_jar) != EXPECTED_JAR:
            raise ValueError("The live System does not contain the verified call-completion JAR")
        original_dex, patched_dex = work / "before.dex", work / "after.dex"
        source, verified = work / "source", work / "verified"
        with ZipFile(source_jar) as archive:
            dex_name, = [name for name in archive.namelist() if helper["DEX_NAME"].fullmatch(name)
                         and b"Initial attach data profile updated as \x00" in archive.read(name)
                         and b"doOemInitialOperations\x00" in archive.read(name)]
            original_payload = archive.read(dex_name)
            helper["verify_dex"](original_payload)
            original_dex.write_bytes(original_payload)
            subprocess.run([*baksmali, "-o", source, original_dex], check=True)
            before = inventory(source)
            original = (source / MANAGER).read_text()
            updated = patch(original, (source / HOOK).read_text(),
                            (source / DEFAULT_CLASS).read_text(), helper["methods"])
            original_methods, updated_methods = (helper["methods"](text) for text in (original, updated))
            differences = {name for name, body in original_methods.items() if updated_methods.get(name) != body}
            if original_methods.keys() != updated_methods.keys() or differences != {METHOD}:
                raise ValueError("The patch changed unrelated DataProfileManager methods")
            (source / MANAGER).write_text(updated)
            intended = inventory(source)
            subprocess.run([*smali, "-o", patched_dex, source], check=True)
            payload = patched_dex.read_bytes()
            helper["verify_dex"](payload)
            if payload[:8] != original_payload[:8]:
                raise ValueError("DEX version changed")
            subprocess.run([*baksmali, "-o", verified, patched_dex], check=True)
            after = inventory(verified)
            if after != intended or before.keys() != after.keys() or {
                name for name in before if before[name] != after[name]
            } != {MANAGER} or TRACKER not in before:
                raise ValueError("DEX round trip changed an unrelated class or the prior call tracker is absent")
            with ZipFile(result, "x") as rebuilt:
                rebuilt.comment = archive.comment
                for item in archive.infolist():
                    rebuilt.writestr(copy.copy(item), payload if item.filename == dex_name else archive.read(item))
            with ZipFile(result) as rebuilt:
                if rebuilt.testzip() or archive.namelist() != rebuilt.namelist() or any(
                    rebuilt.read(name) != (payload if name == dex_name else archive.read(name))
                    for name in archive.namelist()
                ):
                    raise ValueError("Invalid rebuilt telephony-common JAR")
    report = {
        "model": "SM-G998B",
        "source_system_sha256": EXPECTED_SYSTEM,
        "source_telephony_sha256": EXPECTED_JAR,
        "patched_telephony_sha256": helper["sha256"](result),
        "changed_dex_entry": dex_name,
        "changed_class": str(MANAGER),
        "changed_method": METHOD,
        "unchanged_dex_classes": len(before) - 1,
        "original_call_tracker_class_sha256": before[TRACKER],
        "previous_call_completion_preserved": True,
        "existing_oem_hook_preserved": True,
        "apn_profiles_or_carrier_config_changed": False,
        "dex_roundtrip_verified": True,
        "handset_execution_verified": False,
    }
    receipt.write_text(json.dumps(report, indent=2) + "\n")
    print(receipt.read_text(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-system", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    build(args.source_system, args.output)
