#!/usr/bin/env python3
"""Record the exact payloads used in the two host-only EROFS integration images."""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def receipt(project, source, expected=None):
    with (project / source).open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if expected and digest != expected:
        raise ValueError(f"Previously verified input changed at {source}")
    return {"source": source, "sha256": digest}


def vendor_manifest(project):
    donor = ET.parse(project / "donor-vintf-eu203/system_ext-vintf/manifest.xml")
    reference = ET.parse(project / "baseline-current-android17/system_ext-vintf/manifest.xml")
    original = {entry.findtext("version") for entry in donor.findall("vendor-ndk")}
    matching = [entry for entry in reference.findall("vendor-ndk") if entry.findtext("version") == "30"]
    if "30" in original or len(matching) != 1:
        raise ValueError("Unexpected VNDK input manifests")
    donor.getroot().append(deepcopy(matching[0]))
    ET.indent(donor, space="    ")
    path = "integration-build/system_ext-vndk30-manifest.xml"
    content = ET.tostring(donor.getroot(), encoding="utf-8", xml_declaration=True)
    file = project / path
    if not file.is_file() or file.read_bytes() != content:
        file.write_bytes(content)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("--hal-matrix", help="project-relative exact p3s matrix supplement")
    parser.add_argument("--output", default="integration-build/fixture-plan.json")
    args = parser.parse_args()
    project = args.project
    system_files = [
        {
            "target": "system/apex/com.android.runtime.apex", "replace": True,
            **receipt(project, "runtime-fix/signed-fixture-v3/com.android.runtime.apex",
                      "bbbc7a8068a4746cd9fb328e7d5756ea1a6bc7277342de38abf68ea7bda18204"),
        },
        {
            "target": "system/etc/init/hw/init.rc", "replace": True,
            **receipt(project, "overlay-build/init-patch-verify/system/etc/init/hw/init.rc",
                      "dc7d6123d47f0f48f7fdc78f7da3a33eecd659cc977f659fb965b88fbb277d87"),
        },
    ]
    overlays = project / "overlay-eu203-vintf/system/etc/vintf"
    matrix_paths = sorted(path.relative_to(project).as_posix() for path in overlays.glob("*.xml"))
    if args.hal_matrix:
        matrix_paths.append(args.hal_matrix)
    for source in matrix_paths:
        system_files.append({
            "target": f"system/etc/vintf/{Path(source).name}", "replace": False,
            "metadata": "system/etc/vintf/compatibility_matrix.device.xml", **receipt(project, source),
        })

    plan = {
        "scope": "Offline integration fixtures. Runtime APEX uses a disposable host test key.",
        "system": {
            "files": system_files,
            "supplement_tar": receipt(project, "runtime-fix/system-stage/system-ARM32-additions.tar",
                                      "7076569649816fef53f94fdc74f15345b9c947e4f56755d8e9d7b14a44382f8c"),
        },
        "system_ext": {
            "files": [
                {
                    "target": "apex/com.android.vndk.v30.apex", "replace": False,
                    "metadata": "apex/com.android.compos.apex",
                    **receipt(project, "validation/platform-probe/prior-verified/com.android.vndk.v30.apex",
                              "189ea2aab862412c0a19e1af811542d8d4051980560cd0c53c6733bcf39e79f5"),
                },
                {
                    "target": "etc/vintf/manifest.xml", "replace": True,
                    **receipt(project, vendor_manifest(project)),
                },
            ],
        },
    }
    output = project / args.output
    output.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
