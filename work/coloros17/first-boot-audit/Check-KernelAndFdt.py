#!/usr/bin/env python3
"""Check ARM64 entry bytes, embedded config and Samsung applied-device-tree provenance."""

import argparse
import ctypes
import gzip
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack_from
import tarfile
from zipfile import ZipFile


def digest(data):
    return sha256(data).hexdigest()


def check_entry(boot, expected_image, map_path):
    image = boot[4096:4096 + unpack_from("<I", boot, 8)[0]]
    if image != expected_image.read_bytes():
        raise ValueError("Boot kernel differs from the exact retained linked Image")
    start = image.index(b"IKCFG_ST") + 8
    config = gzip.decompress(image[start:image.index(b"IKCFG_ED", start)])
    names = {"_text", "primary_entry", "stext", "start_kernel", "selinux_init", "linux_banner"}
    symbols = {cols[2]: int(cols[0], 16) for row in map_path.read_text().splitlines()
               if len(cols := row.split()) == 3 and cols[2] in names}
    branch_offset = next(off for off in (0, 4) if unpack_from("<I", image, off)[0] & 0xfc000000 == 0x14000000)
    immediate = unpack_from("<I", image, branch_offset)[0] & 0x03ffffff
    if immediate & (1 << 25):
        immediate -= 1 << 26
    target = branch_offset + 4 * immediate
    banner_start = symbols["linux_banner"] - symbols["_text"]
    banner_end = image.index(0, banner_start)
    record = {"image_sha256": digest(image), "embedded_config_sha256": digest(config),
              "header_sha256": digest(image[:64]), "entry_branch_file_offset": branch_offset,
              "branch_target_file_offset": target,
              "target_is_linked_entry": symbols["_text"] + target == symbols.get("primary_entry", symbols.get("stext")),
              "entry_code_first_4k_sha256": digest(image[target:target + 4096]),
              "kernel_banner": image[banner_start:banner_end].decode().strip(),
              "linked_symbols": {name: hex(addr) for name, addr in symbols.items()}}
    return record, config


def vendor_dtb(image, parser):
    align = parser["aligned"]
    page = unpack_from("<I", image, 12)[0]
    header, length = unpack_from("<2I", image, 2096)
    start = align(header, page) + align(len(parser["section"](image)), page)
    return image[start:start + length]


def apply_overlay(library, base, overlay):
    capacity = len(base) + len(overlay) + 65536
    output = ctypes.create_string_buffer(capacity)
    original = ctypes.create_string_buffer(base)
    fragment = ctypes.create_string_buffer(overlay)
    code = library.fdt_open_into(original, output, capacity)
    if code != 0:
        return None, f"fdt_open_into={code}"
    code = library.fdt_overlay_apply(output, fragment)
    return (output.raw, None) if code == 0 else (None, f"fdt_overlay_apply={code}")


def merged_fdt(library, base, overlay, parser):
    table, props = parser["table"], parser["properties"]
    base_table, bases = table(base)
    overlay_table, overlays = table(overlay)
    selectors = [(row["id"], row["revision"], row["custom"]) for row in overlay_table["entries"]]
    merged = {}
    for base_index, core in enumerate(bases):
        for index, fragment in enumerate(overlays):
            data, failure = apply_overlay(library, core, fragment)
            merged[(base_index, index)] = (props(data), None) if data else (None, failure)
    return base_table, selectors, merged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("project", "prior_archive", "prior_build_out", "libfdt", "report"):
        parser.add_argument(item, type=Path)
    args = parser.parse_args()
    root = args.project
    boot_parser = runpy.run_path(root / "overlay-build/inspect-p3s-boot-reference.py")
    tools = runpy.run_path(root / "release-signing/inspect-trust.py")
    tree_parser = runpy.run_path(root / "release-signing/compare-dtbo.py")
    candidate = root / "release-signing/owner-rom-avb"
    built = root / "policy-release/kernel-with-symbols"
    names = ("boot", "vendor_boot", "dtbo")
    with ZipFile(args.prior_archive) as archive:
        prior = {name: archive.read(f"{name}.img") for name in names}
    owner = {name: (candidate / f"{name}.img").read_bytes() for name in names}
    for name in ("boot", "vendor_boot"):
        if digest(prior[name]) != boot_parser["BOOT_DIGESTS"][f"{name}.img"]:
            raise ValueError(f"Archived {name} differs from verified prior readback")
    stock_ap, = (root / "firmware/stock/verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    with tarfile.open(stock_ap, mode="r:") as archive:
        stock = {name: tools["tool"]("lz4", "-dc", input_data=archive.extractfile(f"{name}.img.lz4").read())
                 for name in ("vendor_boot", "dtbo")}
    a, config_a = check_entry(prior["boot"], args.prior_build_out / "arch/arm64/boot/Image", args.prior_build_out / "System.map")
    b, config_b = check_entry(owner["boot"], built / "Image", built / "System.map")
    library = ctypes.CDLL(str(args.libfdt))
    prior_base = vendor_dtb(prior["vendor_boot"], boot_parser)
    candidate_base = vendor_dtb(owner["vendor_boot"], boot_parser)
    stock_base = vendor_dtb(stock["vendor_boot"], boot_parser)
    baset, base_sel, base_merge = merged_fdt(library, prior_base, prior["dtbo"], tree_parser)
    swap_cell = lambda cell: int.from_bytes(cell.to_bytes(4, "big"), "little")
    swapped_base_selectors = [(item, revision, [swap_cell(cell) for cell in custom])
                              for item, revision, custom in base_sel]
    lanes = {}
    for label, base, overlay in (("stock_matched", stock_base, stock["dtbo"]),
                                 ("rc1_matched", prior_base, prior["dtbo"]),
                                 ("flashed_coloros_matched", candidate_base, owner["dtbo"]),
                                 ("rc1_base_stock_dtbo", prior_base, stock["dtbo"])):
        table, selectors, merges = merged_fdt(library, base, overlay, tree_parser)
        rows = []
        for (base_index, overlay_index), (props, failure) in merges.items():
            record = {"base_index": base_index, "overlay_index": overlay_index, "merge_error": failure}
            reference, reference_failure = base_merge.get((base_index, overlay_index), (None, "no_prior_pair"))
            if failure is None and reference_failure is None:
                record["merged_different_properties"] = [{"path": node, "name": name}
                    for node, name in sorted(reference.keys() | props.keys())
                    if reference.get((node, name)) != props.get((node, name))]
            rows.append(record)
        lanes[label] = {"vendor_dtb_sha256": digest(base), "base_table": table,
                        "prior_overlay_selectors_match": selectors == base_sel,
                        "overlay_custom_cells_match_prior_after_byte_swap": selectors == swapped_base_selectors,
                        "merges": rows}
    result = {"scope": "Host ARM64 target and libfdt validation. Samsung firmware behavior is outside this test.",
              "prior_kernel": a, "coloros_kernel": b,
              "embedded_configs_identical": config_a == config_b == (built / "rebuilt-kernel.config").read_bytes(),
              "retained_prior_base_table": baset, "fdt_lanes": lanes}
    args.report.write_text(json.dumps(result, indent=2) + "\n")
    print(args.report)


if __name__ == "__main__":
    main()
