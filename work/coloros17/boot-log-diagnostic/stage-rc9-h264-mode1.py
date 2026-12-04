#!/usr/bin/env python3
"""Admit only the Samsung nonsecure H.264 decoder in RC9 Codec2 mode 1."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile


DUMP = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs")
LIBRARY = "/system/lib64/libsfplugin_ccodec.so"
ORIGINAL = "9989b905576e5c627d2e6d4c1cbf179f6e5fe380562e6d7e2108f7ea772932c6"
HOOK = 0xE6ED4
HOOK_ORIGINAL = 0x350168E0
LEGACY_SUFFIX = 0xE9BF0
ADMIT_AT_LAST_RANK = 0xE9C5C
STUB = 0xF8238
COMPONENT = "c2.exynos.h264.decoder"
PROGRAM_HEADER = struct.Struct("<II6Q")


def assemble(folder):
    source = folder / "codec-gate.s"
    source.write_text(f'''\
.text
.global start
start:
    cmp     x20, #{len(COMPONENT)}
    b.ne    fallback
    ldr     x8, [x19]
    ldr     x9, [x19, #8]
    ldur    x10, [x19, #14]
    adr     x11, expected
    ldp     x12, x13, [x11]
    ldur    x14, [x11, #14]
    cmp     x8, x12
    ccmp    x9, x13, #0, eq
    ccmp    x10, x14, #0, eq
    b.eq    admit_at_last_rank
fallback:
    b       legacy_suffix
.balign 8
expected:
    .ascii  "{COMPONENT}"
''')
    obj, elf, raw = (folder / name for name in ("gate.o", "gate.elf", "gate.bin"))
    subprocess.run(["aarch64-linux-gnu-as", "-o", obj, source], check=True)
    subprocess.run(["aarch64-linux-gnu-ld", "-o", elf, "-e", "start", f"-Ttext=0x{STUB:x}",
                    f"--defsym=admit_at_last_rank=0x{ADMIT_AT_LAST_RANK:x}",
                    f"--defsym=legacy_suffix=0x{LEGACY_SUFFIX:x}", obj], check=True)
    subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", elf, raw], check=True)
    payload = raw.read_bytes()
    disassembly = subprocess.check_output(["aarch64-linux-gnu-objdump", "-d", elf], text=True)
    if not payload.endswith(COMPONENT.encode()) or not (
            "e9c5c <admit_at_last_rank>" in disassembly and "e9bf0 <legacy_suffix>" in disassembly):
        raise ValueError("Expected direct branches to the exact legacy and last-rank targets")
    return payload


def patch(original, payload):
    if sha256(original).hexdigest() != ORIGINAL:
        raise ValueError("The Codec2 plugin differs from the verified RC9 live library")
    if original[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<HH", original, 16) != (3, 183):
        raise ValueError("Expected a little-endian AArch64 shared object")
    if struct.unpack_from("<I", original, HOOK)[0] != HOOK_ORIGINAL:
        raise ValueError("Unexpected mode 1 branch opcode")
    start = struct.unpack_from("<Q", original, 32)[0]
    stride, count = struct.unpack_from("<HH", original, 54)
    if stride != PROGRAM_HEADER.size:
        raise ValueError("Unexpected ELF program header size")
    headers = [(offset, PROGRAM_HEADER.unpack_from(original, offset))
               for offset in range(start, start + stride * count, stride)]
    executable, = [(offset, header) for offset, header in headers if header[:2] == (1, 5)]
    header_offset, (_, _, file_offset, vaddr, _, file_size, memory_size, _) = executable
    if file_offset != vaddr or file_size != memory_size or file_offset + file_size != STUB:
        raise ValueError("Unexpected executable segment extent")
    load, = [header for _, header in headers if header[0] == 1 and header[2] == 0xFC000]
    end = STUB + len(payload)
    if len(payload) > 128 or end > load[2] or (STUB - 1) // 4096 != (end - 1) // 4096:
        raise ValueError("The stub must stay in the existing RX page before the next LOAD")
    if any(original[STUB:end]):
        raise ValueError("The planned stub overlaps nonzero bytes after the executable segment")

    # CBNZ W0 retains the comparison that led into the original suffix fallback.
    distance = STUB - HOOK
    if distance % 4 or not -(1 << 20) <= distance < (1 << 20):
        raise ValueError("The replacement branch cannot reach the stub")
    branch = (HOOK_ORIGINAL & ~0x00FFFFE0) | ((distance // 4 & 0x7FFFF) << 5)
    candidate = bytearray(original)
    struct.pack_into("<I", candidate, HOOK, branch)
    candidate[STUB:end] = payload
    struct.pack_into("<QQ", candidate, header_offset + 32, file_size + len(payload), memory_size + len(payload))
    return candidate, branch, header_offset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    receipt = args.output.with_suffix(".so.receipt.json")
    if args.output.exists() or receipt.exists():
        raise FileExistsError("Use unused plugin and receipt paths")
    original = subprocess.check_output([DUMP, "--cat", f"--path={LIBRARY}", args.system])
    with tempfile.TemporaryDirectory(prefix="rc9-h264-mode1-") as folder:
        payload = assemble(Path(folder))
    candidate, branch, header_offset = patch(original, payload)
    with args.output.open("xb") as stream:
        stream.write(candidate)
    record = {
        "model": "SM-G998B",
        "system_path": LIBRARY,
        "source_sha256": ORIGINAL,
        "candidate_sha256": sha256(candidate).hexdigest(),
        "image_build_only": True,
        "library_bytes": len(candidate),
        "exact_component": COMPONENT,
        "only_changes_mode": 1,
        "rank": 4294967295,
        "hook_offset": hex(HOOK),
        "old_hook_opcode": hex(HOOK_ORIGINAL),
        "new_hook_opcode": hex(branch),
        "rx_header_offset": hex(header_offset),
        "stub_offset": hex(STUB),
        "stub_bytes": len(payload),
        "legacy_suffix_path": hex(LEGACY_SUFFIX),
        "last_rank_path": hex(ADMIT_AT_LAST_RANK),
        "hardware_decode_validated": False,
    }
    with receipt.open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
