"""Build the signed no-wipe RC9 update for Samsung IMS and ePDG startup."""

import runpy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STARTUP = runpy.run_path(str(HERE / "stage-startup-repair.py"))
PACKAGING = runpy.run_path(str(HERE / "package-lifecycle-trial.py"))
SYSTEM = STARTUP["SYSTEM"]
BASELINE = {
    "system": "cf4c4bac57dca5b4e96b955917b532fdf77a3702e6c001ca1e0e292c526e9cb6",
    "odm": "9f2c3a6f27664d1da82965198e8aae1c04b88facff7fa57d20e6751e9ac49e2b",
}
CONTEXTS = Path("system/etc/selinux/plat_property_contexts")
EPDG_PATH = Path("system/etc/sysconfig/p3s-epdg-start.xml")
VERSION = b"sys.ims.versionCode"
PROPERTY_TYPE = "u:object_r:p3s_ims_version_code_prop:s0"
EPDG_CONFIG = b'''<?xml version="1.0" encoding="utf-8"?>
<config>
    <allow-in-power-save-except-idle package="com.sec.epdg" />
</config>
'''


def stage_system(source, output):
    def replace(root):
        contents = (root / CONTEXTS).read_bytes()
        if any(line.split()[:1] == [VERSION] for line in contents.splitlines()):
            raise ValueError("IMS version property already has an exact label")
        entry = VERSION + b" " + PROPERTY_TYPE.encode() + b" exact int\n"
        return {CONTEXTS: contents.rstrip() + b"\n" + entry}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    additions={EPDG_PATH: EPDG_CONFIG},
                    source_sha256=BASELINE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    STARTUP["verify_attach_policy"](compiled)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    epdg = "u:r:p3s_samsung_epdg:s0:c130,c257,c512,c768"
    decisions = (
        ("ims-version-set", ims, "property_service", "set", "allowed"),
        ("ims-version-read", ims, "file", "read", "allowed"),
        ("epdg-version-set", epdg, "property_service", "set", "denied"),
        ("shell-version-set", "u:r:shell:s0", "property_service", "set", "denied"),
    )
    request = "".join(f"permit\t{name}\t{domain}\t{PROPERTY_TYPE}\t{cls}\t{perm}\n"
                      for name, domain, cls, perm, _ in decisions)
    measured = subprocess.run([checker, compiled], input=request, text=True,
                              capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in measured.splitlines()) != {
        row[0]: row[-1] for row in decisions
    }:
        raise ValueError(f"Unexpected IMS version policy:\n{measured}")
    print(measured, end="", flush=True)


def package(release, sources, output, baseline=BASELINE, stem="service-start", odm_companion=None):
    names = ("system_ext", "product", "my_product")
    companions = {name: PACKAGING["PINS"]["COMPANIONS"][name] for name in names}
    companions["vendor"] = "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134"
    if odm_companion is not None:
        companions["odm"] = odm_companion
    native = release.parent / "SM-G998B-RC9-r4-native-hardware"
    updater, = (native / "twrp-final").glob("*-install-owner-signed.zip")
    PACKAGING["DELIVERY"]["package"](
        output, release / (stem + "-twrp"), sources=sources, baseline=baseline,
        companions=companions, updater_archive=updater, label="ims-" + stem, preflight=True,
    )


def stage_epdg_followup(release):
    source = release / "service-start-images/system.img"
    baseline = {"system": "51b363ee9938a4ee02883b5f06afb8d4c5652528d91bcd67303e906f31bf9038"}
    output = release / "epdg-service-start-images"
    output.mkdir(exist_ok=True)

    def replace(root):
        if (root / EPDG_PATH).read_bytes() != EPDG_CONFIG:
            raise ValueError("Expected the previously tested ePDG startup configuration")
        # Activity Manager's regular service-start policy checks the full idle allowlist.
        return {EPDG_PATH: EPDG_CONFIG.replace(b"allow-in-power-save-except-idle", b"allow-in-power-save")}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    source_sha256=baseline["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])
    package(release, {"system": source}, output, baseline, "epdg-service-start",
            odm_companion="dcd52c8f4ec100959792671f8e85358aa3e086a191c59bcdd04d9a2cccacdca4")


if __name__ == "__main__":
    part = sys.argv[1]
    release = Path(sys.argv[2])
    output = release / "service-start-images"
    output.mkdir(exist_ok=True)
    sources = {"system": release / "dependency-repair-images/system.img",
               "odm": release / "attach-repair-images/odm.img"}
    if part == "system":
        stage_system(sources[part], output)
    elif part == "odm":
        STARTUP["build_odm"](sources[part], BASELINE[part], HERE / "ims-service-start.cil",
                             output, verify_policy)
    elif part == "package":
        package(release, sources, output)
    elif part == "epdg-followup":
        stage_epdg_followup(release)
    else:
        raise ValueError(f"Unknown stage {part}")
