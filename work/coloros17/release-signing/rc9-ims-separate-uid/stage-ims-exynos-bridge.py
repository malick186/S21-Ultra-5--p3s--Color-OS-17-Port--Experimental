"""Restore Samsung C2's multiclientd HIDL bridge without granting direct modem access."""

import re
import runpy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-call-control.py"))
IMSD, SYSTEM = PREVIOUS["IMSD"], PREVIOUS["SYSTEM"]
SYSTEM_SHA = "46d911ea41452db22b418cefecc9887d3f0d9f3abf11a59af04f81b961a9ca1d"
APK_SHA = "06b4a2166d4ec8ccc6e9df0564e82a39375560e6847f2ed49403bf05e3708449"
ENGINE_SHA = "d1f9d42e941ec112b3aa0f4aa239c5b86b6dc1e728f9d1a6fc81b4d4860cfea2"
STEM = "exynos-bridge"
STOCK = Path("/opt/codex-rom/monsterrom-p3s/source/out/fw/SM-G998B_AUT/system")
DAEMON = Path("system/bin/multiclientd")
INIT = Path("system/etc/init/p3s-ims-radio-bridge.rc")
EXE_LABEL = b"u:object_r:p3s_ims_radio_bridge_exec:s0"
LIB_LABEL = b"u:object_r:system_lib_file:s0"
DONOR = {
    DAEMON: "596996203d2103ea348da86eb62311947e17adc4516da6e87e5a68b88889b56c",
    Path("system/lib64/vendor.samsung.hardware.radio.bridge-V1-ndk.so"):
        "08cd8be40611824867f7298c1e99344db7ab8cff52be1e919fcbf2a89c1a2912",
    Path("system/lib64/vendor.samsung.hardware.radio.bridge@2.0.so"):
        "25f495c30bdfbdc1492ea28e76f35d274473566302505b0a72556d9c92a1f4df",
    Path("system/lib64/vendor.samsung.hardware.radio.bridge@2.1.so"):
        "5c531befc2960eb049430eb183582a6c5fab802e2602fd080d65f022fd532fa5",
    Path("system/lib64/vendor.samsung.hardware.radio-V1-ndk.so"):
        "1509206a7972bd97c71da0e6d8fa8900d7873897cb966986fb3baa562f4bac62",
}


def stage_system(source, output):
    init = (HERE / "ims-exynos-bridge.rc").read_bytes()
    if f"seclabel u:r:p3s_ims_radio_bridge:{IMSD['LEVEL']}".encode() not in init:
        raise ValueError("The bridge must keep the dedicated IMS security categories")
    additions = {INIT: init}
    dependencies = set()
    for name, expected in DONOR.items():
        file = STOCK / name
        if SYSTEM["digest"](file) != expected:
            raise ValueError(f"Unexpected C2 bridge dependency {name}")
        metadata = subprocess.run(["readelf", "-d", file], text=True, capture_output=True, check=True).stdout
        dependencies.update(re.findall(r"Shared library: \[([^\]]+)\]", metadata))
        additions[name] = file.read_bytes()
    modes = {name: (0o644, LIB_LABEL + b"\0") for name in DONOR if name != DAEMON}
    modes[DAEMON] = (0o755, EXE_LABEL + b"\0")

    def replace(root):
        if SYSTEM["digest"](root / IMSD["IMS"]) != APK_SHA or SYSTEM["digest"](root / IMSD["ENGINE"]) != ENGINE_SHA:
            raise ValueError("System lacks the verified IMS client baseline")
        libraries = {file.name for file in (root / "system/lib64").iterdir()}
        missing = dependencies - libraries - {file.name for file in DONOR}
        if missing:
            raise ValueError(f"Missing bridge dynamic dependencies: {sorted(missing)}")
        path = root / IMSD["CONTEXTS"]
        contexts = path.read_bytes()
        names = {line.split()[0] for line in contexts.splitlines() if line.strip()}
        if b"/system/bin/multiclientd" in names:
            raise ValueError("Unexpected multiclientd label")
        return {IMSD["CONTEXTS"]: contexts.rstrip(b"\n") + b"\n/system/bin/multiclientd " + EXE_LABEL + b"\n"}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    additions=additions, addition_metadata=modes, source_sha256=SYSTEM_SHA,
                    source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    IMSD["verify_policy"](compiled)
    level = IMSD["LEVEL"]
    ims = f"u:r:p3s_samsung_ims:{level}"
    bridge = f"u:r:p3s_ims_radio_bridge:{level}"
    radio = "u:r:rild:s0"
    tests = (
        ("bridge-start", "u:r:init:s0", bridge, "process", "transition", "allowed"),
        ("bridge-listen", bridge, bridge, "unix_stream_socket", "listen", "allowed"),
        ("bridge-hal", bridge, "u:object_r:hal_telephony_hwservice:s0", "hwservice_manager", "find", "allowed"),
        ("bridge-radio", bridge, radio, "binder", "call", "allowed"),
        ("radio-callback", radio, bridge, "binder", "call", "allowed"),
        ("ims-bridge", ims, bridge, "unix_stream_socket", "connectto", "allowed"),
        ("ims-wrong-category", "u:r:p3s_samsung_ims:s0:c1,c256,c512,c768", bridge,
         "unix_stream_socket", "connectto", "denied"),
        ("untrusted-bridge", f"u:r:untrusted_app:{level}", bridge, "unix_stream_socket", "connectto", "denied"),
        ("system-app-bridge", "u:r:system_app:s0", bridge, "unix_stream_socket", "connectto", "denied"),
        ("shell-bridge", "u:r:shell:s0", bridge, "unix_stream_socket", "connectto", "denied"),
        ("ims-direct-radio", ims, radio, "unix_stream_socket", "connectto", "denied"),
        ("bridge-direct-radio", bridge, radio, "unix_stream_socket", "connectto", "denied"),
    )
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    request = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in tests)
    result = subprocess.run([checker, compiled], input=request, capture_output=True, text=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {row[0]: row[-1] for row in tests}:
        raise ValueError(f"Unexpected Exynos bridge permissions:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    system = release / "vonr-images" / "system.img"
    odm = release / "samsung-imsd-p3im-images" / "odm.img"
    output = release / (STEM + "-images")
    output.mkdir(exist_ok=True)
    if phase == "system":
        stage_system(system, output)
    elif phase == "odm":
        IMSD["STARTUP"]["build_odm"](odm, PREVIOUS["ODM_SHA"], HERE / "ims-exynos-bridge.cil",
                                     output, verify_policy)
    elif phase == "package":
        PREVIOUS["package"](release, system, output, stem=STEM, baseline=SYSTEM_SHA, odm_source=odm)
    else:
        raise ValueError(f"Unknown phase {phase}")
