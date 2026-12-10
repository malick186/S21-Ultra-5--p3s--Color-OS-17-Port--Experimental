"""Restore the Samsung capability Binder contract in RC9's IMS shared library."""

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
DEFINITIONS = runpy.run_path(str(HERE.parent / "build-rc9-fingerprint-enrollment.py"))["class_definitions"]
BASE = {"system": "6a10cdc58cb0c197a0168eb1f54500287924fdc82fd0657982c371598f1ae7fa"}
ODM = "a8c081744ebb85ee695a6168694852c527ca7bca11263c49e3d0e3d157842cc5"
IMS_JAR = Path("system/framework/imsmanager.jar")
IMS_SHA = "b7f3069f37331f01069ef4f61ecc757d2a1f4f62b7a6e6c857567576688357c2"
VOIP_JAR = Path("system/framework/voip-common.jar")
VOIP_SHA = "0838cf2905c24179994a216d191e20de2cc0fc18fe8db94d476091d9d2aac185"
DONOR_SHA = "e3fa11b4d7afa04f9afd1647c967d5f1ce61ab799b89041c90f0a2503d2cc042"
IMS_PACKAGE = "com/samsung/android/ims/"
FAMILIES = {
    "options/SemImsCapabilityService": ("", "$Default", "$Stub", "$Stub$Proxy"),
    "options/SemCapabilityServiceEventListener": ("", "$Default", "$Stub", "$Stub$Proxy"),
    "options/SemCapabilities": ("", "-IA", "$1", "$Builder", "$FeatureFetchType", "$FetchType"),
    "util/SemImsUri": ("", "-IA", "$1", "$UriType"),
    "util/SemTelUri": ("",),
}
CLASSES = {IMS_PACKAGE + family + suffix for family, suffixes in FAMILIES.items() for suffix in suffixes}
SIP_TYPES = {
    b"gov/nist/javax/sip/address/GenericURI.smali",
    b"gov/nist/javax/sip/address/SipUri.smali",
    b"gov/nist/javax/sip/parser/URLParser.smali",
}


def capability_dex(donor, scratch):
    if SYSTEM["digest"](donor) != DONOR_SHA:
        raise ValueError("Unexpected donor framework JAR")
    with ZipFile(donor) as archive:
        source = archive.read("classes6.dex")
    expected = {(name + ".smali").encode() for name in CLASSES}
    if not expected <= set(DEFINITIONS(source)):
        raise ValueError("The donor DEX lacks a pinned capability class")
    dex = scratch / "donor.dex"
    dex.write_bytes(source)
    tree = scratch / "smali"
    java = ["java", "-cp", SYSTEM["TOOLS"] / "apktool.jar"]
    subprocess.run([*java, "com.android.tools.smali.baksmali.Main", "disassemble", "--classes",
                    ",".join(f"L{name};" for name in sorted(CLASSES)), dex, "-o", tree], check=True)
    refs = {ref for file in tree.rglob("*.smali")
            for ref in re.findall(r"L(com/samsung/android/ims/[A-Za-z0-9_/$-]+);", file.read_text())}
    if not refs <= CLASSES:
        raise ValueError(f"Unresolved Samsung capability references: {sorted(refs - CLASSES)}")
    output = scratch / "capability.dex"
    subprocess.run([*java, "com.android.tools.smali.smali.Main", "assemble", "--api", "29", tree, "-o", output],
                   check=True)
    payload = output.read_bytes()
    if set(DEFINITIONS(payload)) != expected:
        raise ValueError("Unexpected capability class inventory in the assembled DEX")
    return payload, expected


def append_ims_dex(original, output, payload, defined):
    with ZipFile(original) as before, ZipFile(output, "x") as after:
        dex_names = [name for name in before.namelist() if re.fullmatch(r"classes(?:\d+)?\.dex", name)]
        expected = ["classes.dex", *(f"classes{n}.dex" for n in range(2, len(dex_names) + 1))]
        if dex_names != expected or any(defined & set(DEFINITIONS(before.read(name))) for name in dex_names):
            raise ValueError("Unexpected IMS JAR DEX inventory or duplicate definitions")
        addition = f"classes{len(dex_names) + 1}.dex"
        for entry in before.infolist():
            after.writestr(entry, before.read(entry))
        after.writestr(addition, payload, compress_type=ZIP_STORED)
    with ZipFile(original) as before, ZipFile(output) as after:
        if (after.namelist() != before.namelist() + [addition] or after.testzip()
                or after.read(addition) != payload
                or any(before.read(name) != after.read(name) for name in before.namelist())):
            raise ValueError("The IMS JAR changed outside the additive DEX")
    return output.read_bytes()


def stage(release):
    source = release / "vsim-library-images/system.img"
    output = release / "ims-capability-images"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p3s-ims-capability-") as folder:
        scratch = Path(folder)
        payload, defined = capability_dex(release / "epdg-trace/monster-framework.jar", scratch)

        def replace(root):
            if SYSTEM["digest"](root / IMS_JAR) != IMS_SHA or SYSTEM["digest"](root / VOIP_JAR) != VOIP_SHA:
                raise ValueError("Unexpected RC9 shared JAR baseline")
            with ZipFile(root / VOIP_JAR) as voip:
                sip_classes = {cls for name in voip.namelist() if name.endswith(".dex")
                               for cls in DEFINITIONS(voip.read(name))}
                if not SIP_TYPES <= sip_classes:
                    raise ValueError("RC9 boot SIP parser does not supply the URI types")
            return {IMS_JAR: append_ims_dex(root / IMS_JAR, scratch / "imsmanager.jar", payload, defined)}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"])
    STAGING["package"](release, {"system": source}, output, BASE, "ims-capability", odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
