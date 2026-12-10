"""Give Samsung's stock bridge access to its existing IMS peer identity check."""

import runpy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BRIDGE = runpy.run_path(str(HERE / "stage-ims-exynos-bridge.py"))
IMSD, SYSTEM = BRIDGE["IMSD"], BRIDGE["SYSTEM"]
SYSTEM_SHA = "4fbe7d632690caa33a752073f9f9bd4325fdfa2747dcb0565557b1f22631aa96"
ODM_SHA = "bce24e51c845e357feaeb149ac60fb3201f4510ef26143434f7b28552c18ceea"
STEM = "exynos-bridge-peer"


def stage_system(source, output):
    init = (HERE / "ims-exynos-bridge.rc").read_bytes()
    path = BRIDGE["INIT"]

    def replace(root):
        group = b"group radio\n"
        if init.count(group) != 1 or (root / path).read_bytes() != init:
            raise ValueError("Unexpected multiclientd group baseline")
        return {path: init.replace(group, b"group radio readproc\n")}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    source_sha256=SYSTEM_SHA,
                    source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    BRIDGE["verify_policy"](compiled)
    level = IMSD["LEVEL"]
    daemon = f"u:r:p3s_ims_radio_bridge:{level}"
    ims = f"u:r:p3s_samsung_ims:{level}"
    tests = (
        ("ims-proc-search", daemon, ims, "dir", "search", "allowed"),
        ("ims-proc-read", daemon, ims, "file", "read", "allowed"),
        ("other-app-proc", daemon, f"u:r:untrusted_app:{level}", "file", "read", "denied"),
        ("other-ims-category", daemon, "u:r:p3s_samsung_ims:s0:c1,c256,c512,c768", "file", "read", "denied"),
    )
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    request = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in tests)
    result = subprocess.run([checker, compiled], input=request, capture_output=True, text=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {row[0]: row[-1] for row in tests}:
        raise ValueError(f"Unexpected modem bridge peer permissions:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    baseline = release / "exynos-bridge-images"
    system, odm = baseline / "system.img", baseline / "odm.img"
    output = release / (STEM + "-images")
    output.mkdir(exist_ok=True)
    if phase == "system":
        stage_system(system, output)
    elif phase == "odm":
        IMSD["STARTUP"]["build_odm"](odm, ODM_SHA, HERE / "ims-exynos-bridge-peer.cil", output, verify_policy)
    elif phase == "package":
        BRIDGE["PREVIOUS"]["package"](release, system, output, stem=STEM, baseline=SYSTEM_SHA,
                                      odm_source=odm, odm_baseline=ODM_SHA)
    else:
        raise ValueError(f"Unknown phase {phase}")
