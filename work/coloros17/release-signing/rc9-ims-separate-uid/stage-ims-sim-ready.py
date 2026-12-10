"""Build the signed Samsung IMS SIM and telephony readiness repair."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBLICATION = runpy.run_path(str(HERE / "stage-ims-publication.py"))
RADIO_STATE = runpy.run_path(str(HERE / "stage-ims-radio-state.py"))
EPDG = PUBLICATION["EPDG"]
COMPAT = PUBLICATION["COMPAT"]
SOURCE_SHA = "6d6051cf043185f2dbeb0d3c3796006f3b670c61b41789b817d1bb859a861aa9"
TARGET_SHA = "7571940ae5d70a8b2a49c551e6d1453211463cfb1cac53c50f8db348f9becd02"
SYSTEM = PUBLICATION["SYSTEM"]
STARTUP = PUBLICATION["STARTUP"]
BASE = {
    "system": "5f4f56845d5f0cd1769b072c63b8feb9d69c22af04fa0ea0d16d4e5424f6265a",
    "odm": "88c5f503055ac2a47c821eb95e2e8a4bb2999901c4b2a27d9bd83924cd347c41",
}
STEM = "sim-ready"


def patch_sources(tree, folder):
    handler = tree / "com/sec/internal/ims/core/RegistrationManagerHandler.smali"
    code = handler.read_text()
    check = (r'(?ms)(^\.method protected handleSimReady\(ILcom/sec/internal/helper/AsyncResult;\)V\n'
             r'    \.registers \d+\n)\s+\.line 560\s+'
             r'iget-object v0, p0, Lcom/sec/internal/ims/core/RegistrationManagerHandler;->mContext:Landroid/content/Context;'
             r'\s+const-string v1, "com.android.phone"\s+'
             r'invoke-static \{v0, v1\}, Lcom/sec/internal/helper/os/PackageUtils;->isProcessRunning'
             r'\(Landroid/content/Context;Ljava/lang/String;\)Z')
    code, matched = re.subn(check, lambda match: match[1] + "\n    .line 560\n"
                            f"    invoke-static {{}}, {COMPAT}->isPhoneServiceReady()Z", code)
    if matched != 1:
        raise ValueError("Missing the pinned registration readiness check")
    handler.write_text(code)

    sim = tree / "com/sec/internal/ims/core/sim/SimManager.smali"
    code = sim.read_text()
    method, = re.finditer(r"(?ms)^\.method public getSimOperator\(\)Ljava/lang/String;\n.*?^\.end method$", code)
    slot = "    iget p0, p0, Lcom/sec/internal/ims/core/sim/SimManager;->mSimSlot:I"
    if method[0].count(slot) != 1:
        raise ValueError("Missing the pinned per-slot operator lookup")
    new = method[0].replace(slot, slot + "\n\n"
                            f"    invoke-static {{v0, p0}}, {COMPAT}->simOperator(Ljava/lang/String;I)Ljava/lang/String;"
                            "\n\n    move-result-object v0")
    sim.write_text(code[:method.start()] + new + code[method.end():])

    compat = tree / (COMPAT[1:-1] + ".smali")
    compat_dir = folder / "compat"
    compat_dir.mkdir()
    source = compat_dir / compat.name
    source.write_text(compat.read_text().rstrip() + "\n\n" + (HERE / "ims-sim-ready-methods.smali").read_text())
    smali = EPDG["APKS"]["smali"]
    assembled = folder / "compat.dex"
    smali("smali", "assemble", "--api", "29", compat_dir, "-o", assembled)
    normalized = folder / "normalized"
    smali("baksmali", "disassemble", "--sequential-labels", assembled, "-o", normalized)
    compat.write_bytes((normalized / (COMPAT[1:-1] + ".smali")).read_bytes())


def build(original, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-sim-ready-") as directory:
        folder = Path(directory)

        def edit(blob, stage):
            return EPDG["rewrite_dex"](blob, stage, lambda tree: patch_sources(tree, folder))

        signed = EPDG["APKS"]["patch_apk"]("imsservice", original, SOURCE_SHA, folder, edit,
                                          permission="android.permission.READ_PRECISE_PHONE_STATE")
        with output.open("xb") as file:
            file.write(signed)


def verify_policy(compiled):
    RADIO_STATE["verify_policy"](compiled)
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    target = "u:object_r:radio_service:s0"
    cases = {
        "ims-find-telephony": (ims, target, "service_manager", "find", "allowed"),
        "ims-add-telephony": (ims, target, "service_manager", "add", "denied"),
    }
    query = "".join("permit\t" + "\t".join((name, *values[:-1])) + "\n" for name, values in cases.items())
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {name: values[-1] for name, values in cases.items()}:
        raise ValueError(f"Unexpected standard telephony service policy:\n{result}")
    print(result, end="", flush=True)


def stage(phase, release):
    baseline = release / "radio-state-images"
    output = release / f"{STEM}-images"
    output.mkdir(exist_ok=True)
    sources = {part: baseline / f"{part}.img" for part in BASE}
    if phase == "system":
        candidate = baseline / "ims-sim-ready-trial.apk"
        if SYSTEM["digest"](candidate) != TARGET_SHA:
            raise ValueError("Expected the APK already verified in the Android trial")

        def replace(root):
            target = PUBLICATION["IMS"]
            if SYSTEM["digest"](root / target) != SOURCE_SHA:
                raise ValueError("Unexpected baseline IMS APK")
            return {target: candidate.read_bytes()}

        SYSTEM["stage"](sources[phase], None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "ims-telephony-lookup.cil", output, verify_policy)
    elif phase == "package":
        EPDG["STAGING"]["package"](release, sources, output, BASE, STEM)
    else:
        raise ValueError(f"Unknown phase {phase}")


if __name__ == "__main__":
    action, *arguments = sys.argv[1:]
    if action == "apk":
        build(*(Path(argument) for argument in arguments))
    else:
        release, = arguments
        stage(action, Path(release))
