#!/usr/bin/env python3
"""Stage the exact prior framework declarations for the verified stock p3s HALs."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET


PRIOR_MATRIX_SHA256 = "e4d8a8a12cde96cf7280f16d2dbbd557749691d3f5a2ee7d05fb48e8570c5f2e"
HIDL = re.compile(r"(?P<package>[^@]+)@(?P<version>[0-9.]+)::(?P<interface>[^/]+)/(?P<instance>.+)")
AIDL = re.compile(r"(?P<package>.+)\.(?P<interface>[^/.]+)/(?P<instance>\S+) \(@(?P<version>\d+)\)")


def identity(entry):
    for kind, expression in (("hidl", HIDL), ("aidl", AIDL)):
        if match := expression.fullmatch(entry):
            return {"format": kind, **match.groupdict()}
    raise ValueError(f"Unexpected HAL declaration {entry}")


def supports_version(kind, minimum, maximum, target):
    if kind == "aidl":
        return int(minimum) <= int(target) <= int(maximum or minimum)
    major, lowest = (int(value) for value in minimum.split("."))
    target_major, target_minor = (int(value) for value in target.split("."))
    return target_major == major and lowest <= target_minor <= int(maximum or lowest)


def supports(node, entry):
    if node.get("format", "hidl") != entry["format"] or node.findtext("name") != entry["package"]:
        return False
    versions = [child.text for child in node.findall("version")]
    if not versions and entry["format"] == "aidl":
        versions = ["1"]
    if not any(supports_version(entry["format"], *version.partition("-")[::2], entry["version"])
               for version in versions):
        return False
    for interface in node.findall("interface"):
        if interface.findtext("name") != entry["interface"]:
            continue
        if any(child.text == entry["instance"] for child in interface.findall("instance")):
            return True
        if any(re.fullmatch(child.text, entry["instance"]) for child in interface.findall("regex-instance")):
            return True
    return False


def canonical(node):
    return ET.canonicalize(ET.tostring(node, encoding="unicode"), strip_text=True)


def stage(reference, context_audit, output, report):
    source = reference.read_bytes()
    if hashlib.sha256(source).hexdigest() != PRIOR_MATRIX_SHA256:
        raise ValueError("Prior Device VINTF matrix does not match the captured p3s baseline")
    prior = ET.fromstring(source)
    coverage = json.loads(context_audit.read_bytes())["unresolved_vintf_instances"]
    if len(coverage) != 39 or any(not item["explicit_contexts"] for item in coverage):
        raise ValueError("Expected explicit Samsung stock context coverage for every HAL")

    entries = [(item, identity(item["vintf_instance"])) for item in coverage]
    packages = {entry["package"] for _, entry in entries}
    if len(packages) != 33:
        raise ValueError("Unexpected set of p3s HAL packages")

    candidates = [node for node in prior.findall("hal") if node.findtext("name") in packages]
    selected = [node for node in candidates if any(supports(node, entry) for _, entry in entries)]
    for item, entry in entries:
        if not any(supports(node, entry) for node in selected):
            raise ValueError(f"No exact prior declaration supports {item['vintf_instance']}")

    matrix = ET.Element(prior.tag, prior.attrib)
    matrix.append(ET.Comment("Prior p3s HAL declarations matching explicit stock C2 service contexts."))
    for node in selected:
        matrix.append(copy.deepcopy(node))
    ET.indent(matrix, space="    ")
    tree = ET.ElementTree(matrix)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as file:
        tree.write(file, encoding="utf-8", xml_declaration=True)
    emitted = ET.parse(output).getroot()
    if [canonical(node) for node in emitted.findall("hal")] != [canonical(node) for node in selected]:
        raise ValueError("The written matrix changed a selected prior HAL declaration")

    data = {
        "scope": "Exact prior framework HAL declarations with verified stock C2 service-context names.",
        "reference_sha256": PRIOR_MATRIX_SHA256,
        "supplement_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "hardware_packages": len(packages),
        "exact_prior_hal_elements": len(selected),
        "stock_instance_count": len(entries),
        "hal_instances": [item for item, _ in entries],
    }
    report.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"{len(selected)} exact prior HAL elements cover {len(entries)} stock instances in {len(packages)} packages")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("context_audit", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    stage(args.reference, args.context_audit, args.output, args.report)


if __name__ == "__main__":
    main()
