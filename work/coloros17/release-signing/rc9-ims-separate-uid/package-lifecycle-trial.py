"""Owner-sign the RC9 IMS trial and its exact no-wipe rollback."""

import runpy
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
PINS = runpy.run_path(str(SCRIPTS / "package-rc9-slot2-selection.py"))
DELIVERY = runpy.run_path(str(SCRIPTS / "rc9-native-hardware/package.py"))


def package(release, startup=False, attach=False):
    native = release.parent / "SM-G998B-RC9-r4-native-hardware"
    parts = ("odm", "system")
    hashes = {
        "odm": "e632db0a5fab5aabca29fc0061efb611b5df387f5f1a3c91544653c34b0b25cb",
        "system": "f425cd559f4d82c1adfc883741fe922d752855d11e7b3107343e303cf207aead",
    }
    companions = {name: PINS["COMPANIONS"][name] for name in ("system_ext", "product", "my_product")}
    companions["vendor"] = "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134"
    updater, = (native / "twrp-final").glob("*-install-owner-signed.zip")
    stem = "startup-repair" if startup else "lifecycle-trial"
    source = native / "native-v2"
    if attach:
        stem = "attach-repair"
        source = release / "startup-repair-images"
        hashes = runpy.run_path(str(Path(__file__).with_name("stage-startup-repair.py")))["ATTACH_BASE"]
    elif startup:
        source = release / "lifecycle-trial-images"
        hashes = runpy.run_path(str(Path(__file__).with_name("stage-startup-repair.py")))["OLD"]
    DELIVERY["package"](
        release / (stem + "-images"), release / (stem + "-twrp"),
        sources={name: source / (name + ".img") for name in parts},
        baseline=hashes, companions=companions, updater_archive=updater,
        label="ims-" + stem, preflight=True,
    )


if __name__ == "__main__":
    package(Path(sys.argv[1]), startup=sys.argv[2:] == ["--startup"], attach=sys.argv[2:] == ["--attach"])
