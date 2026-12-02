#!/usr/bin/env python3
"""Correct the fatal-reboot command-line value offset in the exact RC6 init ELF."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import tempfile


ORIGINAL_SHA256 = "61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc"
PATCHED_SHA256 = "bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee"
BUILD_ID = "3c420063f9c1903352b0980cb44689a5"
REBOOT_KEY = b"androidboot.init_fatal_reboot_target"
REBOOT_KEY_OFFSET = 0x201EB
INSTRUCTION_ADDRESS = 0x11FEC4
ORIGINAL_INSTRUCTION = 0x91005E76
IMM12_SHIFT = 10
IMM12_MASK = 0xFFF << IMM12_SHIFT


def executable_file_offset(data, address):
    if data[:7] != b"\x7fELF\x02\x01\x01" or unpack_from("<HH", data, 16) != (3, 183):
        raise ValueError("Expected the Android ARM64 position-independent init executable")
    start, = unpack_from("<Q", data, 32)
    size, count = unpack_from("<HH", data, 54)
    for index in range(count):
        kind, flags, offset, vaddr, _, fsize, _, _ = unpack_from("<IIQQQQQQ", data, start + index * size)
        if kind == 1 and flags & 1 and vaddr <= address <= vaddr + fsize - 4:
            return offset + address - vaddr
    raise ValueError("The fatal-target parser instruction is outside the executable mappings")


def disassemble(objdump, image, immediate):
    command = [str(objdump), "-d", f"--start-address={INSTRUCTION_ADDRESS:#x}",
               f"--stop-address={INSTRUCTION_ADDRESS + 4:#x}", str(image)]
    completed = subprocess.run(command, capture_output=True, text=True, check=True)
    evidence = f"add\tx22, x19, #{immediate:#x}"
    if evidence not in completed.stdout:
        raise ValueError(f"Independent ARM64 disassembly did not show {evidence!r}")


def build(source_path, output, objdump):
    source = source_path.read_bytes()
    if sha256(source).hexdigest() != ORIGINAL_SHA256:
        raise ValueError("The input must be extracted from the exact RC6 System image")
    offset = executable_file_offset(source, INSTRUCTION_ADDRESS)
    before, = unpack_from("<I", source, offset)
    if (before != ORIGINAL_INSTRUCTION or source[REBOOT_KEY_OFFSET:REBOOT_KEY_OFFSET + len(REBOOT_KEY)] != REBOOT_KEY
            or source.count(bytes.fromhex(BUILD_ID)) != 1):
        raise ValueError("The shipped init instruction, key string or Build ID differs")
    before_immediate = (before & IMM12_MASK) >> IMM12_SHIFT
    after_immediate = len(REBOOT_KEY) + 1  # Skip the full key and its equals sign.
    after = (before & ~IMM12_MASK) | (after_immediate << IMM12_SHIFT)
    candidate = source[:offset] + pack("<I", after) + source[offset + 4:]
    changed_bytes = [index for index in range(offset, offset + 4) if source[index] != candidate[index]]
    if sha256(candidate).hexdigest() != PATCHED_SHA256 or changed_bytes != [offset + 1]:
        raise ValueError("The parser fix does not match the exact one-byte delivery")

    proof = {
        "path_inside_system": "/system/bin/init",
        "original_sha256": ORIGINAL_SHA256,
        "patched_sha256": PATCHED_SHA256,
        "bytes": len(source),
        "elf_build_id_unchanged": BUILD_ID,
        "instruction_virtual_address": f"{INSTRUCTION_ADDRESS:#x}",
        "instruction_file_offset": offset,
        "old_instruction_hex": f"{before:08x}",
        "new_instruction_hex": f"{after:08x}",
        "old_disassembly": f"add x22, x19, #{before_immediate}",
        "new_disassembly": f"add x22, x19, #{after_immediate}",
        "changed_byte_offsets": changed_bytes,
        "unchanged_bytes_except_single_instruction": True,
    }
    disassemble(objdump, source_path, before_immediate)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="verify-init-parser-", dir=output.parent) as staging:
        image = Path(staging) / "init.arm64"
        image.write_bytes(candidate)
        disassemble(objdump, image, after_immediate)
        report = Path(staging) / "init-parser-proof.json"
        report.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        output.mkdir(exist_ok=False)
        report.rename(output / report.name)
        image.rename(output / image.name)
    print(f"Verified patched init SHA-256 {PATCHED_SHA256}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-init", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--objdump", default="aarch64-linux-gnu-objdump")
    args = parser.parse_args()
    build(args.source_init, args.output_dir, args.objdump)


if __name__ == "__main__":
    main()
