"""Stage isolated VINTF metadata trees for host compatibility checks."""

import argparse
from pathlib import Path
import shutil


def copy_metadata(source, partition):
    destination = partition / "etc" / "vintf"
    if source.is_dir():
        shutil.copytree(source, destination)
    else:
        destination.mkdir(parents=True)


def stage(source, output):
    baseline = source / "baseline-current-android17"
    donor = source / "donor-vintf-eu203"
    hardware = source / "stock-vendor-c2" / "reference"
    overlay = source / "overlay-eu203-vintf" / "system" / "etc" / "vintf"
    variants = {
        "oneui-control": (baseline, baseline / "vendor-vintf", False),
        "oneui-stock-vendor-control": (baseline, hardware / "vendor" / "vintf", False),
        "donor-stock-vendor": (donor, hardware / "vendor" / "vintf", False),
        "donor-overlay-stock-vendor": (donor, hardware / "vendor" / "vintf", True),
        "donor-overlay-captured-vendor": (donor, baseline / "vendor-vintf", True),
    }
    for name, (framework, vendor, add_overlay) in variants.items():
        root = output / name
        for partition in ("system", "system_ext", "product"):
            copy_metadata(framework / f"{partition}-vintf", root / partition)
        copy_metadata(vendor, root / "vendor")
        odm = (
            baseline / "odm-vintf"
            if vendor.parent == baseline
            else hardware / "odm" / "vintf"
        )
        copy_metadata(odm, root / "odm")
        (root / "apex").mkdir()

        if add_overlay:
            for xml in sorted(overlay.glob("*.xml")):
                destination = root / "system" / "etc" / "vintf" / xml.name
                if destination.exists():
                    raise RuntimeError(f"Overlay duplicates an existing manifest: {xml.name}")
                shutil.copy2(xml, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False)
    stage(args.project, args.output)


if __name__ == "__main__":
    main()
