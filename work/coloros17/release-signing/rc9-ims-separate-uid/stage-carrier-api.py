"""Add the selected Samsung carrier APIs and the unavailable engineering status to RC9."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent
STAGING = runpy.run_path(str(HERE / "stage-service-start.py"))
SYSTEM = STAGING["SYSTEM"]
BASE = {"system": "a7d89da8d5fb22afbf8175ecf9af234b960cae5c24a5e17ba75f92b62f2e79de"}
ODM = "dcd52c8f4ec100959792671f8e85358aa3e086a191c59bcdd04d9a2cccacdca4"
FRAMEWORK_SHA = "ff07c631531881c3e210844ee43e90c18104fbd245cd089ee9d87ff673118790"
META_SHA = "7c004509369f30232d4a736f8a3b0ab586d769b0510bff133f2293d8a6a0b958"
DONOR_SHA = "e3fa11b4d7afa04f9afd1647c967d5f1ce61ab799b89041c90f0a2503d2cc042"
FRAMEWORK = Path("system/framework/framework.jar")
ENGINEERING = "com/samsung/android/service/EngineeringMode/EngineeringModeManager"
CARRIER = tuple("com/samsung/android/feature/" + name for name in (
    "SemCarrierFeature", "SemCarrierFeature-IA", "SemCarrierFeature$SemCarrierFeatureHolder",
    "FeatureUtil", "SecCarrier", "TextDecoder",
))
ENGINEERING_UNAVAILABLE = f""".class public final L{ENGINEERING};
.super Ljava/lang/Object;

.method public constructor <init>(Landroid/content/Context;)V
    .locals 0
    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public isConnected()Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public getStatus(I)I
    .locals 1
    const/16 v0, -0x3e8
    return v0
.end method
"""


def build_apis(donor, scratch, definitions):
    if SYSTEM["digest"](donor) != DONOR_SHA:
        raise ValueError("Unexpected MonsterROM framework")
    selected = {(name + ".smali").encode() for name in CARRIER}
    with ZipFile(donor) as framework:
        dex = framework.read("classes6.dex")
    if not selected <= set(definitions(dex)):
        raise ValueError("The pinned donor DEX lacks one of the required carrier classes")
    source = scratch / "donor.dex"
    source.write_bytes(dex)
    tree = scratch / "smali"
    java = ["java", "-cp", SYSTEM["TOOLS"] / "apktool.jar"]
    subprocess.run([*java, "com.android.tools.smali.baksmali.Main", "disassemble", "--classes",
                    ",".join(f"L{name};" for name in CARRIER), source, "-o", tree], check=True)
    manager = tree / (ENGINEERING + ".smali")
    manager.parent.mkdir(parents=True, exist_ok=True)
    manager.write_text(ENGINEERING_UNAVAILABLE)
    result = scratch / "rc9-carrier-apis.dex"
    subprocess.run([*java, "com.android.tools.smali.smali.Main", "assemble", "--api", "29",
                    tree, "-o", result], check=True)
    payload = result.read_bytes()
    expected = selected | {(ENGINEERING + ".smali").encode()}
    if set(definitions(payload)) != expected:
        raise ValueError("Unexpected class inventory in the RC9 API DEX")
    return payload, expected


def stage(release):
    source = release / "user-scope-rescan-images/system.img"
    output = release / "carrier-api-images"
    output.mkdir(exist_ok=True)
    definitions = runpy.run_path(str(HERE.parent / "build-rc9-fingerprint-enrollment.py"))["class_definitions"]
    with tempfile.TemporaryDirectory(prefix="p3s-carrier-api-") as folder:
        scratch = Path(folder)
        api, classes = build_apis(release / "epdg-trace/monster-framework.jar", scratch, definitions)

        def replace(root):
            original = root / FRAMEWORK
            metadata = FRAMEWORK.with_suffix(".jar.fsv_meta")
            sidecar = root / metadata
            if SYSTEM["digest"](original) != FRAMEWORK_SHA or SYSTEM["digest"](sidecar) != META_SHA:
                raise ValueError("Unexpected RC9 framework baseline")
            if SYSTEM["verity_metadata"](original.read_bytes()) != sidecar.read_bytes():
                raise ValueError("Original framework fs-verity sidecar did not reproduce")
            candidate = scratch / "framework.jar"
            with ZipFile(original) as before, ZipFile(candidate, "x") as after:
                dex_names = [name for name in before.namelist() if re.fullmatch(r"classes(?:[0-9]+)?\.dex", name)]
                expected = ["classes.dex", *(f"classes{n}.dex" for n in range(2, len(dex_names) + 1))]
                if dex_names != expected or any(classes & set(definitions(before.read(name))) for name in dex_names):
                    raise ValueError("Unexpected framework DEX order or duplicate class definitions")
                addition = f"classes{len(dex_names) + 1}.dex"
                for entry in before.infolist():
                    after.writestr(entry, before.read(entry))
                after.writestr(addition, api, compress_type=ZIP_STORED)
            with ZipFile(original) as before, ZipFile(candidate) as after:
                if (after.namelist() != before.namelist() + [addition] or after.testzip()
                        or after.read(addition) != api
                        or any(after.read(name) != before.read(name) for name in before.namelist())):
                    raise ValueError("The RC9 framework did not preserve its original contents")
            payload = candidate.read_bytes()
            return {FRAMEWORK: payload, metadata: SYSTEM["verity_metadata"](payload)}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"])
    STAGING["package"](release, {"system": source}, output, BASE, "carrier-api", odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
