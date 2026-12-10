"""Grant the exact platform permission required by Samsung IMS phone-state listeners."""

import runpy
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
APKS = runpy.run_path(str(HERE / "stage-user-scope.py"))
STAGING = APKS["STAGING"]
SYSTEM = STAGING["SYSTEM"]
BASE = {"system": "1bf0901906238979aea79ab48a96c42d83534a02673baefb6584c399a28964c9"}
ODM = "a8c081744ebb85ee695a6168694852c527ca7bca11263c49e3d0e3d157842cc5"
IMS = Path("system/priv-app/imsservice-rc9/imsservice.apk")
IMS_SHA = "a6f43f4b1b72d8642bf1a3004e5c5883936506a310f1910c3eeee1b8406c07d7"
ALLOWLIST = Path("system/etc/permissions/privapp-permissions-rc9-samsung-ims.xml")
ALLOWLIST_SHA = "0e69a1b37b4a6f950d65e65199aa38137f6213a823e9a899b564bac1829ba9a1"
PERMISSION = "android.permission.READ_PRECISE_PHONE_STATE"


def allowlist(path):
    if SYSTEM["digest"](path) != ALLOWLIST_SHA:
        raise ValueError("Unexpected baseline IMS privileged permissions")
    original = path.read_bytes()
    expected = ElementTree.fromstring(original)
    owner, = expected.findall('./privapp-permissions[@package="com.sec.imsservice"]')
    if any(item.get("name") == PERMISSION for item in owner):
        raise ValueError("IMS already has this allowlist entry")
    anchor = b'    <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE" />\n'
    if original.count(anchor) != 1:
        raise ValueError("Missing the unique IMS allowlist insertion point")
    entry = f'    <permission name="{PERMISSION}" />\n'.encode()
    updated = original.replace(anchor, entry + anchor)
    index, = (i for i, node in enumerate(owner)
              if node.get("name") == "android.permission.READ_PRIVILEGED_PHONE_STATE")
    owner.insert(index, ElementTree.Element("permission", {"name": PERMISSION}))
    ElementTree.indent(expected)
    parsed = ElementTree.fromstring(updated)
    ElementTree.indent(parsed)
    if ElementTree.tostring(parsed) != ElementTree.tostring(expected):
        raise ValueError("A privileged permission changed outside the IMS entry")
    return updated


def stage(release):
    source = release / "epdg-system-publication-images/system.img"
    output = release / "ims-listener-images"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p3s-ims-listener-") as folder:
        scratch = Path(folder)

        def replace(root):
            apk = APKS["patch_apk"]("imsservice", root / IMS, IMS_SHA, scratch, permission=PERMISSION)
            return {IMS: apk, ALLOWLIST: allowlist(root / ALLOWLIST)}

        # The new path makes Package Manager reparse the augmented manifest on existing RC9 installations.
        destination = IMS.parent.with_name("imsservice-rc9-listener")
        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"],
                        source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"],
                        rename=(IMS.parent, destination))
    STAGING["package"](release, {"system": source}, output, BASE, "listener-permission", odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
