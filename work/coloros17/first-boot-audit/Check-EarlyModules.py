#!/usr/bin/env python3
"""Compare exact stock and prior modules with the ColorOS kernel exports."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack_from
import tarfile
from zipfile import ZipFile


def digest(data):
    return sha256(data).hexdigest()


def exports(path):
    result = {}
    for line in path.read_text().splitlines():
        crc, name, provider, kind, *namespace = line.split()
        result[name] = (int(crc, 16), provider, kind, *namespace)
    return result


def elf_sections(data):
    if not data.startswith(b"\x7fELF\x02\x01") or unpack_from("<H", data, 18)[0] != 183:
        raise ValueError("Expected an AArch64 ELF kernel module")
    head = unpack_from("<Q", data, 40)[0]
    size, count, str_index = unpack_from("<3H", data, 58)
    headers = [unpack_from("<IIQQQQIIQQ", data, head + index * size) for index in range(count)]
    strings = headers[str_index]
    names = data[strings[4]:strings[4] + strings[5]]
    return {names[name:names.index(0, name)]: data[off:off + length]
            for name, _, _, _, off, length, *_ in headers}


def inspect(image, helpers, baseline, candidate):
    ramdisk = helpers["section"](image)
    entries = dict((name, data) for name, _, data in helpers["entries"](helpers["uncompressed"](ramdisk)[1]))
    page = unpack_from("<I", image, 12)[0]
    header, length = unpack_from("<2I", image, 2096)
    aligned = helpers["aligned"]
    dtb_start = aligned(header, page) + aligned(len(ramdisk), page)
    dtb = image[dtb_start:dtb_start + length]
    modules = {name: data for name, data in entries.items() if name.endswith(".ko")}
    module_stems = {Path(path).stem.replace("-", "_") for path in modules}
    rejected = {}
    missing_module_providers = {}
    vermagic = set()
    counts = {"builtin": 0, "module": 0, "unclassified": 0}
    for name, raw in modules.items():
        sections = elf_sections(raw)
        version = sections[b"__versions"]
        if len(version) % 64:
            raise ValueError(f"Unexpected modversion stride in {name}")
        for row in sections[b".modinfo"].split(b"\0"):
            if row.startswith(b"vermagic="):
                vermagic.add(row[9:].decode())
        for offset in range(0, len(version), 64):
            crc = unpack_from("<Q", version, offset)[0]
            symbol = version[offset + 8:offset + 64].split(b"\0", 1)[0].decode()
            old = baseline.get(symbol)
            new = candidate.get(symbol)
            if new is not None:
                counts["builtin"] += 1
                if new[0] != crc:
                    rejected.setdefault(name, []).append([symbol, hex(crc), hex(new[0])])
            elif old is not None and old[1] != "vmlinux":
                counts["module"] += 1
                provider = Path(old[1]).name.replace("-", "_")
                if provider not in module_stems:
                    missing_module_providers.setdefault(name, []).append([symbol, old[1]])
                if old[0] != crc:
                    rejected.setdefault(name, []).append([symbol, hex(crc), f"prior module provider {hex(old[0])}"])
            else:
                counts["unclassified"] += 1
                rejected.setdefault(name, []).append([symbol, hex(crc), "not in either export table"])
    report = {"image_sha256": digest(image), "module_file_count": len(modules), "import_counts": counts,
              "vermagic_values": sorted(vermagic), "dtb_bytes": len(dtb), "dtb_magic": dtb[:4].hex(),
              "dtb_sha256": digest(dtb), "mismatched_imports": rejected,
              "baseline_module_providers_outside_ramdisk": missing_module_providers, "modules": sorted(modules)}
    return report, {Path(name).name: digest(raw) for name, raw in modules.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("project", "prior_zip", "baseline_symvers", "report"):
        parser.add_argument(item, type=Path)
    args = parser.parse_args()
    root = args.project
    helpers = runpy.run_path(root / "overlay-build/inspect-p3s-boot-reference.py")
    tools = runpy.run_path(root / "release-signing/inspect-trust.py")
    stock_ap, = (root / "firmware/stock/verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    baseline = exports(args.baseline_symvers)
    candidate = exports(root / "policy-release/kernel-with-symbols/Module.symvers")
    with tarfile.open(stock_ap, mode="r:") as archive, archive.extractfile("vendor_boot.img.lz4") as member:
        stock = tools["tool"]("lz4", "-dc", input_data=member.read())
    with ZipFile(args.prior_zip) as archive:
        prior = archive.read("vendor_boot.img")
    flashed = (root / "release-signing/owner-rom-avb/vendor_boot.img").read_bytes()
    result = {"scope": "Static AArch64 module CRC and DTB evidence from exact images. No handset boot."}
    files = {}
    for name, image in (("stock_c2", stock), ("booted_rc1", prior), ("flashed_coloros", flashed)):
        result[name], files[name] = inspect(image, helpers, baseline, candidate)
    old, new = files["stock_c2"], files["booted_rc1"]
    result["stock_to_rc1_modules"] = {"identical": sum(old[key] == new[key] for key in old.keys() & new.keys()),
                                       "changed": sorted(key for key in old.keys() & new.keys() if old[key] != new[key]),
                                       "stock_only": sorted(old.keys() - new.keys()), "prior_only": sorted(new.keys() - old.keys())}
    result["candidate_keeps_rc1_modules"] = files["booted_rc1"] == files["flashed_coloros"]
    result["builtin_export_differences"] = sorted(name for name in candidate.keys() | {
        key for key, record in baseline.items() if record[1] == "vmlinux"} if baseline.get(name) != candidate.get(name))
    args.report.write_text(json.dumps(result, indent=2) + "\n")
    print(args.report)


if __name__ == "__main__":
    main()
