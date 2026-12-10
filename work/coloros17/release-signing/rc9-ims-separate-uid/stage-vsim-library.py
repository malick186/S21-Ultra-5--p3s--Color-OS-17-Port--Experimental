"""Restore the donor VSim library already declared by Samsung IMS on RC9."""

import runpy
import sys
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
STAGING = runpy.run_path(str(HERE / "stage-service-start.py"))
SYSTEM = STAGING["SYSTEM"]
APKS = runpy.run_path(str(HERE / "stage-user-scope.py"))
AXML = APKS["AXML"]
DONOR = Path("/opt/codex-rom/monsterrom-p3s/source/out/target/p3s/work_dir/system")
BASE = {"system": "fc4df618fdbcf3223c4342b0df17551c32b11e5c8fc55f6894213f2de1f016bd"}
ODM = "a8c081744ebb85ee695a6168694852c527ca7bca11263c49e3d0e3d157842cc5"
JAR = Path("system/framework/vsimmanager.jar")
META = JAR.with_suffix(".jar.fsv_meta")
XML = Path("system/etc/permissions/vsimmanager_library.xml")
IMS = Path("system/priv-app/imsservice-rc9-listener/imsservice.apk")
IMS_SHA = "658825c9e3d39b31eff1b1d482bcc0f2679905ef94a5c6378f00f843dbc621fa"
PINS = {
    JAR: "e7a438c9a1ca61ed26c6376a75968e88a909b1aa7a7615b82b7833f2e66c682d",
    META: "e8b951a8ccd07b03be182beb2803f50f10113f146d0c35938859514f8719fe22",
    XML: "1dfdf68929dcebb313525fa85234f57c5eec60ee0c7a54b174a87b5725f54566",
}


def donor_library():
    for path, digest in PINS.items():
        if SYSTEM["digest"](DONOR / path) != digest:
            raise ValueError(f"Unexpected donor VSim payload at {path}")
    payloads = {path: (DONOR / path).read_bytes() for path in PINS}
    if SYSTEM["verity_metadata"](payloads[JAR]) != payloads[META]:
        raise ValueError("The donor VSim fs-verity sidecar did not reproduce")
    registration = ElementTree.fromstring(payloads[XML])
    library, = list(registration)
    if (registration.tag, library.tag, library.attrib) != (
        "permissions", "library", {"name": "vsimmanager", "file": "/system/framework/vsimmanager.jar"}
    ):
        raise ValueError("Unexpected VSim registration")
    definition_reader = runpy.run_path(str(HERE.parent / "build-rc9-fingerprint-enrollment.py"))["class_definitions"]
    with ZipFile(DONOR / JAR) as archive:
        if archive.testzip() or set(archive.namelist()) != {"classes.dex", "META-INF/MANIFEST.MF"}:
            raise ValueError("Unexpected VSim library archive")
        definitions = set(definition_reader(archive.read("classes.dex")))
    prefix = b"com/sec/vsim/attsoftphone/ISupplementaryServiceListener"
    required = {prefix + suffix for suffix in (b".smali", b"$Stub.smali", b"$Stub$Proxy.smali", b"$Default.smali")}
    if not required <= definitions:
        raise ValueError("The VSim library lacks the expected supplementary listener contract")
    return payloads


def verify_consumer(root):
    apk = root / IMS
    if SYSTEM["digest"](apk) != IMS_SHA:
        raise ValueError("Unexpected installed IMS app")
    with ZipFile(apk) as archive:
        _, nodes, _ = AXML["examine"](archive.read(APKS["MANIFEST"]))
    android = AXML["ANDROID"]
    entry, = (attrs for tag, attrs in nodes if tag == "uses-library" and attrs.get((android, "name")) == "vsimmanager")
    if entry.get((android, "required")) != 0:
        raise ValueError("Expected the existing optional IMS VSim dependency")
    return {}


def stage(release):
    source = release / "ims-listener-images/system.img"
    output = release / "vsim-library-images"
    output.mkdir(exist_ok=True)
    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=verify_consumer,
                    additions=donor_library(), source_sha256=BASE["system"],
                    source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"])
    STAGING["package"](release, {"system": source}, output, BASE, "vsim-library", odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
