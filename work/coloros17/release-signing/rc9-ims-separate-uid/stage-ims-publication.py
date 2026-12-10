"""Repair Samsung IMS startup on the RC9 framework and publish its fixed Binder names."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EPDG = runpy.run_path(str(HERE / "stage-epdg-system-publication.py"))
RESTART = runpy.run_path(str(HERE / "stage-ims-restart-count.py"))
SYSTEM = EPDG["SYSTEM"]
STARTUP = EPDG["STARTUP"]
BASE = {
    "system": "7da2957be60e32bbaf565f0a16c5770685063b2dcc5c16e67f2719a781db7f02",
    "odm": "bfb736fc380b62172204f41d618bb8fd9f18dc37dd1a66a1b65ac9852f1bd2c6",
}
IMS = Path("system/priv-app/imsservice-rc9-listener/imsservice.apk")
IMS_SHA = "658825c9e3d39b31eff1b1d482bcc0f2679905ef94a5c6378f00f843dbc621fa"
SERVICES_SHA = "1ed9957a0f2dc48a74c154a5c992fca9402d52a7c09edb57ca7e95dba869fe96"
META_SHA = "df85015028ccd30d115f48486a607e1abcfaf7722a586f42bc2616f3b6e3af50"
STEM = "ims-publication"
CLIENT = EPDG["CLIENT"]
COMPAT = "Lcom/p3s/ims/SamsungTelephony;"
DIRECT_ADD = "Landroid/os/ServiceManager;->addService(Ljava/lang/String;Landroid/os/IBinder;)V"


def update(tree, relative, old, new):
    target = tree / f"com/sec/internal/ims/{relative}.smali"
    original = target.read_text()
    revised, matches = re.subn(old, new, original, flags=re.MULTILINE)
    if matches != 1:
        raise ValueError(f"Expected one match in {relative}, got {matches}")
    target.write_text(revised)


def ims_compatibility(tree, bridge):
    for name in ("ImsServiceBase", "ImsServiceStub"):
        update(tree, f"imsservice/{name}", r"^    sget (v\d+), Landroid/os/Build\$VERSION;->SEM_INT:I$",
               rf"    invoke-static {{}}, {COMPAT}->semVersion()I\n\n    move-result \1")
    for name in ("settings/SmsSetting", "servicemodules/ss/UtServiceModule"):
        update(tree, name, re.escape("Lcom/android/internal/telephony/TelephonyFeatures;->getMainOperatorName"),
               f"{COMPAT}->getMainOperatorName")
    for owner, register, method in (("ImsService", "v1", "publishSecIms"),
                                    ("SemImsServiceStub", "p0", "publishImsBase")):
        update(tree, f"imsservice/{owner}", r"^    invoke-static \{[^\n]+\}, " + re.escape(DIRECT_ADD) + "$",
               f"    invoke-static {{{register}}}, Lcom/p3s/epdg/RoutingClient;->{method}(Landroid/os/IBinder;)V")
    for path, source in ((CLIENT, bridge / CLIENT),
                         (Path(COMPAT[1:-1] + ".smali"), HERE / "SamsungTelephony.smali")):
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as out:
            out.write(source.read_bytes())


def stage_system(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-publication-") as folder:
        scratch = Path(folder)
        bridge = EPDG["compile_bridge"](scratch)

        def replace(root):
            app_work = scratch / "app"
            app_work.mkdir()
            services_work = scratch / "services"
            services_work.mkdir()

            def rewrite(blob, stage):
                return EPDG["rewrite_dex"](blob, stage, lambda tree: ims_compatibility(tree, bridge))

            app = EPDG["APKS"]["patch_apk"]("imsservice", root / IMS, IMS_SHA, app_work,
                                           rewrite, permission="android.permission.READ_PRECISE_PHONE_STATE")
            return {IMS: app} | EPDG["patch_services"](root, bridge, services_work, SERVICES_SHA, META_SHA)

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    RESTART["verify_policy"](compiled)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    system = "u:r:system_server:s0"
    shell = "u:r:shell:s0"
    route = "u:object_r:p3s_epdg_routing_service:s0"
    cases = {
        "ims-find": (ims, route, "service_manager", "find", "allowed"),
        "ims-transfer": (ims, system, "binder", "transfer", "allowed"),
        "shell-publish-bridge": (shell, route, "service_manager", "add", "denied"),
    }
    for endpoint in ("secims", "imsbase"):
        label = f"u:object_r:p3s_{endpoint}_service:s0"
        cases[f"{endpoint}-publish"] = (system, label, "service_manager", "add", "allowed")
        cases[f"{endpoint}-direct"] = (ims, label, "service_manager", "add", "denied")
        cases[f"{endpoint}-shell"] = (shell, label, "service_manager", "add", "denied")
    query = "".join("permit\t" + "\t".join((name, *values[:-1])) + "\n" for name, values in cases.items())
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {name: values[-1] for name, values in cases.items()}:
        raise ValueError(f"Unexpected IMS Binder policy:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    output = release / f"{STEM}-images"
    output.mkdir(exist_ok=True)
    sources = {part: release / "restart-count-images" / f"{part}.img" for part in BASE}
    if phase == "system":
        stage_system(sources[phase], output)
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "ims-system-publication.cil", output, verify_policy)
    elif phase == "package":
        EPDG["STAGING"]["package"](release, sources, output, BASE, STEM)
    else:
        raise ValueError(f"Unknown phase {phase}")
