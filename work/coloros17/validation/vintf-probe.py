"""Build isolated declaration experiments from the failed VINTF host check."""

import argparse
from collections import defaultdict
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET


HIDL = re.compile(r"(?P<package>[^@]+)@(?P<version>[0-9.]+)::(?P<interface>[^/]+)/(?P<instance>.+)")
AIDL = re.compile(r"(?P<package>.+)\.(?P<interface>[^/.]+)/(?P<instance>\S+) \(@(?P<version>\d+)\)")


def unused_instances(log):
    _, found, remaining = log.partition("instances are in the device manifest but not specified")
    if not found:
        raise ValueError("Expected unused device HALs in the official checker output")
    lines = remaining.splitlines()[1:]
    for line in lines:
        if not line.startswith("    "):
            break
        entry = line.strip()
        match = HIDL.fullmatch(entry)
        if match:
            yield "hidl", match.groupdict()
        else:
            match = AIDL.fullmatch(entry)
            if not match:
                raise ValueError(f"Unexpected HAL instance: {entry}")
            yield "aidl", match.groupdict()


def save_xml(root, path):
    ET.indent(root, space="    ")
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def append_text(parent, element, value):
    ET.SubElement(parent, element).text = value


def declare_policy(root):
    path = root / "system/etc/vintf/compatibility_matrix.device.xml"
    matrix = ET.parse(path).getroot()
    sepolicy = matrix.find("sepolicy")
    if sepolicy is None or "30.0" in [node.text for node in sepolicy.findall("sepolicy-version")]:
        raise ValueError("Expected the donor's policy declarations without 30.0")
    append_text(sepolicy, "sepolicy-version", "30.0")
    save_xml(matrix, path)


def declare_vendor_ndk(root):
    path = root / "system_ext/etc/vintf/manifest.xml"
    manifest = ET.parse(path).getroot()
    if "30" in [node.text for node in manifest.findall("vendor-ndk/version")]:
        raise ValueError("Expected the donor's framework manifest without VNDK 30")
    append_text(ET.SubElement(manifest, "vendor-ndk"), "version", "30")
    save_xml(manifest, path)


def declare_stock_hals(root, instances):
    groups = defaultdict(lambda: defaultdict(set))
    for fmt, entry in instances:
        key = fmt, entry["package"], entry["version"]
        groups[key][entry["interface"]].add(entry["instance"])

    matrix = ET.Element("compatibility-matrix", {"version": "9.0", "type": "framework"})
    matrix.append(ET.Comment(" Host declaration experiment only. No runtime support implied. "))
    for (fmt, package, version), interfaces in sorted(groups.items()):
        hal = ET.SubElement(matrix, "hal", {"format": fmt, "optional": "true"})
        append_text(hal, "name", package)
        append_text(hal, "version", version)
        for name, names in sorted(interfaces.items()):
            interface = ET.SubElement(hal, "interface")
            append_text(interface, "name", name)
            for instance in sorted(names):
                append_text(interface, "instance", instance)
    path = root / "system/etc/vintf/compatibility_matrix.p3s-diagnostic.xml"
    save_xml(matrix, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("validation", type=Path)
    args = parser.parse_args()
    validation = args.validation
    source = validation / "vintf-roots/donor-overlay-stock-vendor"
    original_log = validation / "vintf-donor-overlay-stock-vendor.log"
    instances = list(unused_instances(original_log.read_text(encoding="utf-8")))
    if not instances:
        raise ValueError("No stock HAL instances found in official checker output")
    output = validation / "vintf-roots-probe"
    output.mkdir(exist_ok=False)

    for name, vndk, hal_supplement in (
        ("probe-policy-declaration", False, False),
        ("probe-policy-hal-declarations", False, True),
        ("probe-policy-vndk-declarations", True, False),
        ("probe-policy-vndk-hal-declarations", True, True),
    ):
        root = output / name
        shutil.copytree(source, root)
        declare_policy(root)
        if vndk:
            declare_vendor_ndk(root)
        if hal_supplement:
            declare_stock_hals(root, instances)
    print(f"Staged {len(instances)} exact HAL instances in diagnostic roots only")


if __name__ == "__main__":
    main()
