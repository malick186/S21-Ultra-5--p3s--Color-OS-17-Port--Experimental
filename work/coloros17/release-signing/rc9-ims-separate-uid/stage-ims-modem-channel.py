"""Stage the verified IMS APK and the native Exynos HAL client policy."""

import runpy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIM = runpy.run_path(str(HERE / "stage-ims-sim-ready.py"))
SYSTEM, STARTUP = SIM["SYSTEM"], SIM["STARTUP"]
BASE = {
    "system": "a4eacc27b4dfc9576d896252d0363d5e8714c6c965d3a34b6aca7ab6d1c052ea",
    "odm": "0d65382a960e075525eaa8518f0ddbe0ca344d4ce6c7427eec630a4bb067e73e",
}
APK_SHA = "2ac4ef79717fbaa13fc64368e238e6ce30c7d47ef413a57cee86b2d2aef48996"
CONTEXT_SHA = "b5ebad731aa6cd4fa5a31b5b15616bdfeb3574901cbf5c719650bc0fc34cb3d5"
TYPE = "u:object_r:p3s_ims_mmtel_support_prop:s0"
STEM = "modem-channel"


def stage_system(source, output, apk):
    if SYSTEM["digest"](apk) != APK_SHA:
        raise ValueError("Unexpected signed and live-tested APK")

    def replace(root):
        target = SIM["PUBLICATION"]["IMS"]
        contexts = SIM["RADIO_STATE"]["CONTEXTS"]
        if (SYSTEM["digest"](root / target) != SIM["TARGET_SHA"]
                or SYSTEM["digest"](root / contexts) != CONTEXT_SHA):
            raise ValueError("Unexpected IMS APK or property contexts baseline")
        original = (root / contexts).read_bytes()
        keys = (b"persist.sys.ims.supportmmtel1", b"persist.sys.ims.supportmmtel2")
        if any(line.split()[0] in keys for line in original.splitlines() if line.strip()):
            raise ValueError("A Samsung support property is already labeled")
        added = b"".join(key + b" " + TYPE.encode() + b" exact int\n" for key in keys)
        return {target: apk.read_bytes(), contexts: original.rstrip(b"\n") + b"\n" + added}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    SIM["verify_policy"](compiled)
    SIM["PUBLICATION"]["RESTART"]["MNO"]["verify_property"](compiled, TYPE, "mmtel-support")
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    modem = "u:r:rild:s0"
    channel = "u:object_r:hal_telephony_hwservice:s0"
    cases = (
        ("ims-find-channel", ims, channel, "hwservice_manager", "find", "allowed"),
        ("ims-add-channel", ims, channel, "hwservice_manager", "add", "denied"),
        ("ims-modem-call", ims, modem, "binder", "call", "allowed"),
        ("modem-ims-callback", modem, ims, "binder", "call", "allowed"),
    )
    query = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in cases)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {row[0]: row[-1] for row in cases}:
        raise ValueError(f"Unexpected modem HAL policy:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    baseline = release / "sim-ready-images"
    output = release / f"{STEM}-images"
    output.mkdir(exist_ok=True)
    sources = {part: baseline / f"{part}.img" for part in BASE}
    if phase == "system":
        stage_system(sources[phase], output, baseline / "ims-gid2-hqm-trial.apk")
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "ims-modem-channel.cil", output, verify_policy)
    elif phase == "package":
        SIM["EPDG"]["STAGING"]["package"](release, sources, output, BASE, STEM)
    else:
        raise ValueError(f"Unknown phase {phase}")
