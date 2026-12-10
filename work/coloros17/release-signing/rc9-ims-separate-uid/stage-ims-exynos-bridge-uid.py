"""Bind the stock Exynos bridge's IMS peer entry to this RC9 handset's IMS app ID."""

from hashlib import sha256
import runpy
from struct import Struct, pack_into
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PEER = runpy.run_path(str(HERE / "stage-ims-exynos-bridge-peer.py"))
BRIDGE, IMSD, SYSTEM = (PEER[name] for name in ("BRIDGE", "IMSD", "SYSTEM"))
SYSTEM_SHA = "35d28a2277296c3d9ceaf696f090d3436a13f2fe8695466f1d1b16cd8202cacf"
ODM_SHA = "dca6f5ccc80d413cabf327ecc1c7286b4a989a52b72714058cf0ed958036ea40"
STEM = "exynos-bridge-uid"
IMS_APP_ID = 10410
CLIENT_TABLE = 0xD5E0
ENTRY = Struct("<iiQii")
IMS_NAME = b"com.sec.imsservice\0"


def patch_uid(original):
    if sha256(original).hexdigest() != BRIDGE["DONOR"][BRIDGE["DAEMON"]]:
        raise ValueError("Unexpected stock multiclientd executable")
    entries = range(CLIENT_TABLE, 0xD880, ENTRY.size)
    matches = []
    for offset in entries:
        uid, flags, name, restricted, client = ENTRY.unpack_from(original, offset)
        if original[name:name + len(IMS_NAME)] == IMS_NAME:
            if (uid, flags, restricted, client) != (1000, -1, -1, 20):
                raise ValueError("Unexpected Samsung IMS client identity")
            matches.append(offset)
    offset, = matches
    revised = bytearray(original)
    pack_into("<i", revised, offset, IMS_APP_ID)
    if revised[:offset] != original[:offset] or revised[offset + 4:] != original[offset + 4:]:
        raise ValueError("Changed data outside the dedicated IMS client app ID")
    return bytes(revised)


def stage(source, output):
    daemon = BRIDGE["DAEMON"]

    def replace(root):
        if SYSTEM["digest"](root / IMSD["IMS"]) != BRIDGE["APK_SHA"]:
            raise ValueError("Unexpected RC9 IMS APK")
        patched = patch_uid((root / daemon).read_bytes())
        print(f"IMS bridge SHA-256 {sha256(patched).hexdigest()}", flush=True)
        return {daemon: patched}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    source_sha256=SYSTEM_SHA,
                    source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "exynos-bridge-peer-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        BRIDGE["PREVIOUS"]["package"](release, source, output, stem=STEM, baseline=SYSTEM_SHA,
                                      odm_baseline=ODM_SHA)
    else:
        raise ValueError(f"Unknown phase {phase}")
