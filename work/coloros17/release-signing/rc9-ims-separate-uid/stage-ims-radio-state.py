"""Keep Samsung MmTel and its radio-state callback alive on the RC9 framework."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-publication.py"))
EPDG = PREVIOUS["EPDG"]
SYSTEM = PREVIOUS["SYSTEM"]
STARTUP = PREVIOUS["STARTUP"]
BASE = {
    "system": "ebdd904fd11073c98ff5a46bdb44dc8070867b76cbf9400ba6a434503cd3f888",
    "odm": "5fb7c19347e5d2cc9c82e5b03829ecd7fbc1a33f348ed5f2c1241aa5ebbe574b",
}
APK_SHA = "90f81e3b10a2bf978cfc02331191fb3f433f7a3742265974a447eb08520ed7ee"
CONTEXTS = Path("system/etc/selinux/plat_property_contexts")
CONTEXTS_SHA = "4f4e44ca6325ca19170572a129628092f4da6fe0e3646746a9fb3112c12228fc"
TYPE = "u:object_r:p3s_ims_twwan_timer_prop:s0"
STEM = "radio-state"


def fix_mm_tel_context(tree):
    dest = tree / "com/sec/internal/imsphone/MmTelFeatureImpl.smali"
    original = dest.read_text()
    old = "Landroid/telephony/ims/feature/MmTelFeature;->mContext:Landroid/content/Context;"
    field = "mAppContext:Landroid/content/Context;"
    if original.count(old) != 32 or original.count(f"iput-object p1, p0, {old}") != 1:
        raise ValueError("Unexpected MmTel context accesses")
    header = "# instance fields\n"
    if original.count(header) != 1 or field in original:
        raise ValueError("Unexpected MmTel field inventory")
    revised = original.replace(header, f"{header}.field private final {field}\n\n")
    dest.write_text(revised.replace(old, f"Lcom/sec/internal/imsphone/MmTelFeatureImpl;->{field}"))


def fix_radio_state(tree):
    dest = tree / "com/sec/internal/helper/os/ServiceStateWrapper.smali"
    original = dest.read_text()
    pattern = r"(?ms)^\.method public isPsOnlyReg\(\)Z\n.*?^\.end method$"
    match, = re.finditer(pattern, original)
    if match.group().count("Landroid/telephony/ServiceState;->isPsOnlyReg()Z") != 1:
        raise ValueError("Unexpected Samsung packet-switched-only API use")
    # The Samsung modem extension is absent. Use both real WWAN registrations.
    method = (HERE / "ims-ps-only-method.smali").read_text().strip()
    dest.write_text(original[:match.start()] + method + original[match.end():])


def stage_system(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-radio-state-") as folder:
        scratch = Path(folder)

        def replace(root):
            path = root / CONTEXTS
            if SYSTEM["digest"](path) != CONTEXTS_SHA:
                raise ValueError("Unexpected platform property contexts")
            contexts = path.read_bytes()
            key = b"ril.twwan911Timer"
            if any(line.split()[0] == key for line in contexts.splitlines() if line.strip()):
                raise ValueError("The timer is already labeled")
            context = key + b" " + TYPE.encode() + b" exact int\n"

            def edit(tree):
                fix_mm_tel_context(tree)
                fix_radio_state(tree)

            def rewrite(blob, stage):
                return EPDG["rewrite_dex"](blob, stage, edit)

            apk = EPDG["APKS"]["patch_apk"]("imsservice", root / PREVIOUS["IMS"], APK_SHA, scratch,
                                           rewrite, permission="android.permission.READ_PRECISE_PHONE_STATE")
            return {PREVIOUS["IMS"]: apk, CONTEXTS: contexts.rstrip(b"\n") + b"\n" + context}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    PREVIOUS["verify_policy"](compiled)
    PREVIOUS["RESTART"]["MNO"]["verify_property"](compiled, TYPE, "twwan-timer")
    labels = ("u:r:radio:s0", "u:r:rild:s0")
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    cases = {
        "radio-timer-read": (labels[0], TYPE, "file", "read", "allowed"),
        "rild-timer-read": (labels[1], TYPE, "file", "read", "allowed"),
        "radio-timer-set": (labels[0], TYPE, "property_service", "set", "denied"),
        "rild-timer-set": (labels[1], TYPE, "property_service", "set", "denied"),
        "ims-generic-radio-set": (ims, "u:object_r:radio_prop:s0", "property_service", "set", "denied"),
    }
    query = "".join("permit\t" + "\t".join((name, *values[:-1])) + "\n" for name, values in cases.items())
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {name: values[-1] for name, values in cases.items()}:
        raise ValueError(f"Unexpected Samsung timer policy:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    output = release / f"{STEM}-images"
    output.mkdir(exist_ok=True)
    sources = {part: release / "ims-publication-images" / f"{part}.img" for part in BASE}
    if phase == "system":
        stage_system(sources[phase], output)
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "ims-radio-state.cil", output, verify_policy)
    elif phase == "package":
        EPDG["STAGING"]["package"](release, sources, output, BASE, STEM)
    else:
        raise ValueError(f"Unknown phase {phase}")
