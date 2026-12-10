"""Build and owner-sign the RC9 Samsung property and Mapcon repair."""

import runpy
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
STARTUP = runpy.run_path(str(HERE / "stage-startup-repair.py"))
PACKAGING = runpy.run_path(str(HERE / "package-lifecycle-trial.py"))
SYSTEM = STARTUP["SYSTEM"]
SYSTEM_SHA = "dea0a80a9eb85693bd550d53624c86cb63680c28a5000373eb5e722a307bf0c6"
ODM_SHA = "9f2c3a6f27664d1da82965198e8aae1c04b88facff7fa57d20e6751e9ac49e2b"
FRAMEWORK_SHA = "c6dc7234907b40cc997f81c13e00336c0a9c6b45ae6bb5a0e57fd07ec724adfb"
META_SHA = "bca2a53b9f3f7dfd76a91b9dfd08dedffe7589e566a1ff3511c0a080333db8c1"
MAPCON_SHA = "c3650963814b336cdab0edb80cb6b0b0826554ff3eed5d866cbc01bde7caa5fa"
FRAMEWORK = STARTUP["REL"]
MAPCON = Path("system/etc/mapconprovider.xml")


def stage(release, donor):
    blob = donor.read_bytes()
    xml = ElementTree.fromstring(blob)
    if (SYSTEM["digest"](donor) != MAPCON_SHA or xml.tag != "ratpriority"
            or {node.tag for node in xml} != {"mapcon", "ifomtable"}):
        raise ValueError("Unexpected MonsterROM Mapcon source")

    output = release / "dependency-repair-images"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p3s-ims-dependencies-") as folder:
        scratch = Path(folder)
        old_dex = STARTUP["build_bridge"](release, scratch / "old")
        new_dex = STARTUP["build_bridge"](release, scratch / "new", use_android_getter=True)
        definitions = runpy.run_path(str(HERE.parent / "build-rc9-fingerprint-enrollment.py"))["class_definitions"]
        if list(definitions(new_dex)) != [b"android/os/SemSystemProperties.smali"] or b"SamsungPropsHooks" in new_dex:
            raise ValueError("Unexpected dependency or class inventory in the replacement DEX")

        def replace(source):
            original = source / FRAMEWORK
            metadata = FRAMEWORK.with_suffix(".jar.fsv_meta")
            sidecar = source / metadata
            if SYSTEM["digest"](original) != FRAMEWORK_SHA or SYSTEM["digest"](sidecar) != META_SHA:
                raise ValueError("Framework differs from the tested RC9 baseline")
            if SYSTEM["verity_metadata"](original.read_bytes()) != sidecar.read_bytes():
                raise ValueError("Original framework fs-verity metadata did not reproduce")
            candidate = scratch / "framework.jar"
            with ZipFile(original) as before, ZipFile(candidate, "x") as after:
                matches = [entry for entry in before.namelist()
                           if entry.endswith(".dex") and before.read(entry) == old_dex]
                if len(matches) != 1:
                    raise ValueError("Expected one exact match for the installed bridge DEX")
                for item in before.infolist():
                    after.writestr(item, new_dex if item.filename == matches[0] else before.read(item))
            with ZipFile(original) as before, ZipFile(candidate) as after:
                if before.namelist() != after.namelist() or after.testzip() or any(
                    after.read(entry) != (new_dex if entry == matches[0] else before.read(entry))
                    for entry in before.namelist()
                ):
                    raise ValueError("Framework ZIP verification failed")
            payload = candidate.read_bytes()
            return {FRAMEWORK: payload, metadata: SYSTEM["verity_metadata"](payload)}

        source = release / "attach-repair-images/system.img"
        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        additions={MAPCON: blob}, source_sha256=SYSTEM_SHA,
                        source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def package(release):
    source = release / "attach-repair-images/system.img"
    names = ("system_ext", "product", "my_product")
    companions = {name: PACKAGING["PINS"]["COMPANIONS"][name] for name in names}
    companions["odm"] = ODM_SHA
    companions["vendor"] = "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134"
    native = release.parent / "SM-G998B-RC9-r4-native-hardware"
    updater, = (native / "twrp-final").glob("*-install-owner-signed.zip")
    PACKAGING["DELIVERY"]["package"](
        release / "dependency-repair-images", release / "dependency-repair-twrp",
        sources={"system": source}, baseline={"system": SYSTEM_SHA}, companions=companions,
        updater_archive=updater, label="ims-dependency-repair", preflight=True,
    )


if __name__ == "__main__":
    release, donor = map(Path, sys.argv[1:])
    stage(release, donor)
    package(release)
