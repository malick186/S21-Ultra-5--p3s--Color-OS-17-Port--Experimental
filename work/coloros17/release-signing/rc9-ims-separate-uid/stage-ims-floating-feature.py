"""Restore Samsung's IMS floating-feature parser with the compatible feature entries."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
CAPABILITY = runpy.run_path(str(HERE / "stage-ims-capability.py"))
STAGING = CAPABILITY["STAGING"]
SYSTEM = CAPABILITY["SYSTEM"]
DEFINITIONS = CAPABILITY["DEFINITIONS"]
BASE = {"system": "a1fb92747f82d52446fcc5d6bd5d26fe239e930724f457f292a2e1bb58e29c4b"}
ODM = CAPABILITY["ODM"]
IMS_JAR = CAPABILITY["IMS_JAR"]
IMS_SHA = "b68fde5e8671df032dcdcda6a0f3415dc3e587b8fde846a18dd46dbf7f08fcb9"
DONOR = Path("/opt/codex-rom/monsterrom-p3s/source/out/target/p3s/work_dir")
XML = Path("system/etc/floating_feature.xml")
PARSER = "com/samsung/android/feature/SemFloatingFeature"
CLASSES = {PARSER, "com/samsung/android/feature/IFloatingFeature"}
FEATURES = ("SEC_FLOATING_FEATURE_MESSAGE_CONFIG_PACKAGE_NAME", "SEC_FLOATING_FEATURE_SETTINGS_CONFIG_BRAND_NAME")


def feature_xml():
    system = DONOR / "system" / XML
    vendor = DONOR / "vendor/etc/floating_feature.xml"
    expected = {
        system: "f0965a6ee2cc955155f73e31248e072ea6d5578e5af24c58464a6ff9a0196520",
        vendor: "3e1667be8f6509fcbb4e28c7eeb9c96643ca88b7c20cbd23e694a3efcdee49c2",
    }
    if any(SYSTEM["digest"](path) != digest for path, digest in expected.items()):
        raise ValueError("Unexpected Samsung floating-feature configuration")
    original, hardware = (ElementTree.parse(path).getroot() for path in (system, vendor))
    result = ElementTree.Element(original.tag)
    for key in FEATURES:
        entry, = original.findall(key)
        board_entry, = hardware.findall(key)
        if not entry.text or entry.text != board_entry.text:
            raise ValueError(f"Floating-feature value does not match Exynos hardware for {key}")
        result.append(entry)
    ElementTree.indent(result)
    return ElementTree.tostring(result, encoding="utf-8", xml_declaration=True) + b"\n"


def floating_dex(donor, scratch):
    if SYSTEM["digest"](donor) != CAPABILITY["DONOR_SHA"]:
        raise ValueError("Unexpected Samsung donor framework")
    with ZipFile(donor) as archive:
        source = archive.read("classes6.dex")
    expected = {(name + ".smali").encode() for name in CLASSES}
    if not expected <= set(DEFINITIONS(source)):
        raise ValueError("The donor DEX lacks an expected feature parser class")
    dex = scratch / "donor.dex"
    dex.write_bytes(source)
    tree = scratch / "smali"
    java = ["java", "-cp", SYSTEM["TOOLS"] / "apktool.jar"]
    subprocess.run([*java, "com.android.tools.smali.baksmali.Main", "disassemble", "--classes",
                    ",".join(f"L{name};" for name in sorted(CLASSES)), dex, "-o", tree], check=True)
    path = tree / (PARSER + ".smali")
    before = path.read_text()
    # Let each getter read the XML directly after its null-key check.
    hook = r"Lio/mesalabs/unica/FloatingFeatureHooks;->"
    pattern = (r"(?m)^(    :cond_[0-9a-f]+\n)    invoke-static \{p1\}, " + re.escape(hook)
               + r"onGet(?:Boolean|Int|String)\(Ljava/lang/String;\)[^\n]+\n"
               + r"(?:(?!^\.end method)[\s\S])*?^    :cond_[0-9a-f]+\n(?=    iget-object p0, p0, .*->mFeatureList:)")
    after, total = re.subn(pattern, r"\1", before)
    if total != 3 or "Lio/mesalabs/" in after:
        raise ValueError("The pinned parser's donor-only hooks did not match")
    path.write_text(after)
    output = scratch / "floating-feature.dex"
    subprocess.run([*java, "com.android.tools.smali.smali.Main", "assemble", "--api", "29", tree, "-o", output],
                   check=True)
    payload = output.read_bytes()
    if set(DEFINITIONS(payload)) != expected or b"FloatingFeatureHooks" in payload:
        raise ValueError("Unexpected floating-feature DEX inventory")
    return payload, expected


def stage(release):
    source = release / "ims-capability-images/system.img"
    output = release / "floating-feature-images"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p3s-ims-floating-feature-") as folder:
        scratch = Path(folder)
        payload, defined = floating_dex(release / "epdg-trace/monster-framework.jar", scratch)

        def replace(root):
            if SYSTEM["digest"](root / IMS_JAR) != IMS_SHA:
                raise ValueError("Unexpected installed IMS shared JAR")
            return {IMS_JAR: CAPABILITY["append_ims_dex"](root / IMS_JAR, scratch / "imsmanager.jar", payload, defined)}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        additions={XML: feature_xml()}, source_sha256=BASE["system"],
                        source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"])
    STAGING["package"](release, {"system": source}, output, BASE, "floating-feature", odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
