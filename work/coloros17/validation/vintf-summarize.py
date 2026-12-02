"""Summarize official checker results and reconcile static HAL names."""

import argparse
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET


HIDL = re.compile(r"(?P<package>[^@]+)@[0-9.]+::[^/]+/.+")
AIDL = re.compile(r"(?P<package>.+)\.[^/.]+/\S+ \(@\d+\)")
PREFIXES = ("vendor.samsung.", "vendor.samsung_slsi.")


def names(paths, tag, kind):
    for path in paths:
        root = ET.parse(path).getroot()
        if root.tag == tag and root.get("type") == kind:
            for node in root.findall("hal/name"):
                if node.text and node.text.startswith(PREFIXES):
                    yield node.text


def checker_result(path):
    contents = path.read_text(encoding="utf-8")
    declaration_lines = []
    listing = False
    for line in contents.splitlines():
        if "instances are in the device manifest but not specified" in line:
            listing = True
            continue
        if listing and not line.startswith("    "):
            break
        if listing:
            declaration_lines.append(line.strip())

    packages = set()
    for entry in declaration_lines:
        match = HIDL.fullmatch(entry) or AIDL.fullmatch(entry)
        if match is None:
            raise ValueError(f"Unexpected checker instance: {entry}")
        packages.add(match["package"])

    return {
        "status": int(re.search(r"Exit status: (\d+)$", contents).group(1)),
        "verdict": next(line for line in contents.splitlines() if line in {"INCOMPATIBLE", "COMPATIBLE"}),
        "error": next((line.removeprefix("ERROR: ") for line in contents.splitlines() if line.startswith("ERROR: ")), None),
        "undeclared_instances": declaration_lines,
        "undeclared_packages": sorted(packages),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("validation", type=Path)
    args = parser.parse_args()
    validation = args.validation
    project = validation.parent
    report = {path.stem.removeprefix("vintf-"): checker_result(path) for path in sorted(validation.glob("vintf-*.log"))}

    previous = json.loads((project / "one-ui-vintf-comparison.json").read_text(encoding="utf-8-sig"))
    donor_paths = (project / "donor-vintf-eu203").rglob("*.xml")
    donor = set(names(donor_paths, "compatibility-matrix", "framework"))
    captured_framework = set(previous["current_one_ui_framework"]["vendor_hal_names_in_any_matrix"])
    static = {name for name in captured_framework - donor if name.startswith(PREFIXES)}
    overlay = set(names((project / "overlay-eu203-vintf/system/etc/vintf").glob("*.xml"), "compatibility-matrix", "framework"))
    stock = set(names((project / "stock-vendor-c2/reference/vendor/vintf").rglob("*.xml"), "manifest", "device"))
    captured = set(report["donor-overlay-captured-vendor"]["undeclared_packages"])
    exact = set(report["donor-overlay-stock-vendor"]["undeclared_packages"])
    summary = {
        "old_static_missing_package_count": len(static),
        "old_static_missing_packages_also_declared_in_overlay": sorted(static & overlay),
        "old_static_missing_packages_absent_from_raw_stock_vendor_manifest": sorted(static - stock),
        "old_static_missing_packages_absent_from_both_overlay_and_raw_stock_vendor_manifest": sorted(static - stock - overlay),
        "old_static_missing_packages_also_reported_in_official_check_captured_vendor": sorted(static & captured),
        "old_static_missing_packages_also_reported_in_official_check_stock_vendor": sorted(static & exact),
        "official_stock_packages_absent_from_old_static_missing_packages": sorted(exact - static),
    }
    print(json.dumps({"checks": report, "hal_package_reconciliation": summary}, indent=2))


if __name__ == "__main__":
    main()
