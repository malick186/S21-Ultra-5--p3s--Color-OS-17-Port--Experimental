#!/usr/bin/env python3
"""Stage RC9 System with completed accept/hangup callbacks on the default tracker."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
SOURCE_SYSTEM = "af53962e976a5059a75768cf40008021c8a3775fac1baa0c1f8355194fb16cb3"
SOURCE_JAR = "55c3923577a69f2e17395059008d3d8f3e279372cbaeaba3ca91baddce90b303"
TRACKER = Path("com/android/internal/telephony/GsmCdmaCallTracker.smali")
EXTENSION = TRACKER.with_name("IOplusGsmCdmaCallTracker.smali")
HANDLER = ".method public whitelist handleMessage(Landroid/os/Message;)V"
TRACKER_TYPE = "Lcom/android/internal/telephony/GsmCdmaCallTracker;"
EXTENSION_TYPE = "Lcom/android/internal/telephony/IOplusGsmCdmaCallTracker;"
CALLBACKS = (
    ("pswitch_41", "Accept", "rc9_accept_extension"),
    ("pswitch_47", "Hangup", "rc9_hangup_extension"),
)


def patch_handler(tracker_path, extension_path, helpers):
    extension = extension_path.read_text(encoding="utf-8")
    if f".field public static final blacklist DEFAULT:{EXTENSION_TYPE}" not in extension:
        raise ValueError("The audited default call-tracker identity is absent")
    text = tracker_path.read_text(encoding="utf-8")
    methods = helpers["methods"]
    original_methods = methods(text)
    start = text.index(HANDLER)
    end = text.index(".end method", start)
    original_handler = handler = text[start:end]
    for switch, name, extension_branch in CALLBACKS:
        invoke = f"{EXTENSION_TYPE}->handle{name}Complete(Landroid/os/Message;)V"
        no_op = f""".method public blacklist handle{name}Complete(Landroid/os/Message;)V
    .registers 2

    return-void
.end method"""
        old = f"""    :{switch}
    iget-object p0, p0, {TRACKER_TYPE}->mInterfaceImpl:{EXTENSION_TYPE}

    invoke-interface {{p0, p1}}, {invoke}

    return-void"""
        new = f"""    :{switch}
    iget-object v0, p0, {TRACKER_TYPE}->mInterfaceImpl:{EXTENSION_TYPE}

    sget-object v1, {EXTENSION_TYPE}->DEFAULT:{EXTENSION_TYPE}

    if-ne v0, v1, :{extension_branch}

    invoke-direct {{p0}}, {TRACKER_TYPE}->operationComplete()V

    return-void

    :{extension_branch}
    invoke-interface {{v0, p1}}, {invoke}

    return-void"""
        if extension.count(no_op) != 1 or handler.count(old) != 1:
            raise ValueError(f"The audited {name} completion path differs")
        handler = handler.replace(old, new)

    updated = text[:start] + handler + text[end:]
    updated_methods = methods(updated)
    original_methods[HANDLER] = updated_methods[HANDLER]
    if updated_methods != original_methods or original_handler == handler:
        raise ValueError("The patch must change only handleMessage")
    tracker_path.write_text(updated, encoding="utf-8")


def class_inventory(directory, class_text):
    return {
        path.relative_to(directory): hashlib.sha256(class_text(path).encode("utf-8")).hexdigest()
        for path in directory.rglob("*.smali")
    }


def build_jar(original, output, helpers):
    if helpers["sha256"](original) != SOURCE_JAR:
        raise ValueError("Input does not match the installed RC9 telephony JAR")
    java = ["java", "-cp", str(TOOLS / "apktool.jar")]
    baksmali = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    smali = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    with zipfile.ZipFile(original) as archive, tempfile.TemporaryDirectory(prefix="rc9-call-completion-") as temp:
        scratch = Path(temp)
        original_dex, rebuilt_dex = scratch / "original.dex", scratch / "rebuilt.dex"
        source, roundtrip = scratch / "source", scratch / "roundtrip"
        dex_name, = [name for name in archive.namelist() if helpers["DEX_NAME"].fullmatch(name)
                     and b"EVENT_RIL_CONNECTED " in archive.read(name)
                     and b"handleHangupComplete" in archive.read(name)]
        original_payload = archive.read(dex_name)
        helpers["verify_dex"](original_payload)
        original_dex.write_bytes(original_payload)
        subprocess.run([*baksmali, "-o", source, original_dex], check=True)
        before = class_inventory(source, helpers["class_text"])
        patch_handler(source / TRACKER, source / EXTENSION, helpers)
        expected = class_inventory(source, helpers["class_text"])
        if {path for path in before if before[path] != expected[path]} != {TRACKER}:
            raise ValueError("Only GsmCdmaCallTracker may change")
        print("Assembling the audited call-completion branches", flush=True)
        subprocess.run([*smali, "-o", rebuilt_dex, source], check=True)
        patched_payload = rebuilt_dex.read_bytes()
        helpers["verify_dex"](patched_payload)
        if patched_payload[:8] != original_payload[:8]:
            raise ValueError("DEX format version changed")
        subprocess.run([*baksmali, "-o", roundtrip, rebuilt_dex], check=True)
        if class_inventory(roundtrip, helpers["class_text"]) != expected:
            raise ValueError("Round-trip disassembly differs from the intended classes")
        with zipfile.ZipFile(output, "x") as patched:
            patched.comment = archive.comment
            for entry in archive.infolist():
                content = patched_payload if entry.filename == dex_name else archive.read(entry)
                patched.writestr(copy.copy(entry), content)
        with zipfile.ZipFile(output) as patched:
            if patched.testzip() or patched.namelist() != archive.namelist():
                raise ValueError("Patched JAR archive is invalid")
            for name in patched.namelist():
                expected_content = patched_payload if name == dex_name else archive.read(name)
                if patched.read(name) != expected_content:
                    raise ValueError(f"Unexpected JAR member content for {name}")

    return {
        "source_telephony_sha256": SOURCE_JAR,
        "patched_telephony_sha256": helpers["sha256"](output),
        "changed_dex_entry": dex_name,
        "changed_class": str(TRACKER),
        "changed_method": HANDLER,
        "default_completion_events": [102, 103],
        "unchanged_dex_classes": len(before) - 1,
        "dex_roundtrip_verified": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-system", required=True, type=Path)
    parser.add_argument("--source-telephony", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    args.output_dir.mkdir()
    jar_helpers = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    staging = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    patched_jar = args.output_dir / "telephony-common.jar"
    receipt = build_jar(args.source_telephony, patched_jar, jar_helpers)
    (args.output_dir / "telephony-dex-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2), flush=True)
    verity = staging["verity_metadata"](patched_jar.read_bytes())
    staging["stage"](
        args.source_system,
        patched_jar,
        args.output_dir / "system.img",
        source_sha256=SOURCE_SYSTEM,
        source_telephony_sha256=SOURCE_JAR,
        expected_jar=receipt["patched_telephony_sha256"],
        expected_verity=hashlib.sha256(verity).hexdigest(),
    )


if __name__ == "__main__":
    main()
