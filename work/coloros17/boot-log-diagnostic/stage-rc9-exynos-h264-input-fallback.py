#!/usr/bin/env python3
"""Build the RC9 nonsecure Exynos H.264 Codec2 input fallback."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


SYSTEM_SHA256 = "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f"
GATE_SHA256 = "a26f9e5c61add32d17779e7b38e51f3bea3bc6e6a52b93035833e4609758e06f"
INPUT_BRANCH = 0x96D8C
INPUT_ORIGINAL = 0x36000908
POOLED_INPUT = 0x96D90
BASIC_INPUT = 0x96EAC
STUB = 0xF8290
NAME_OFFSET = 312
INSTANCE_NAME_PREFIX = "c2.exynos.h264.decoder#"
EXPECTED_ALLOCATOR = 19


def assembly() -> str:
    return f"""\
.text
.global start
start:
    tbnz    w8, #0, pool_enabled
    b       basic_input
pool_enabled:
    stp     x9, x10, [sp, #-48]!
    stp     x11, x12, [sp, #16]
    str     x13, [sp, #32]
    mov     w9, #{EXPECTED_ALLOCATOR}
    eor     w9, w0, w9
    cbnz    w9, other_component

    ldr     x9, [x19, #{NAME_OFFSET}]
    cbz     x9, other_component
    adr     x10, expected
    mov     w11, #{len(INSTANCE_NAME_PREFIX)}
name_byte:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    eor     w12, w12, w13
    cbnz    w12, other_component
    sub     w11, w11, #1
    cbnz    w11, name_byte

    // setComponent appends the unsigned instance value modulo 997.
    // Require an entire decimal suffix, so secure/unknown names stay pooled.
    mov     w11, #3
instance_digit:
    ldrb    w12, [x9], #1
    sub     w12, w12, #48
    tbnz    w12, #31, other_component
    sub     w12, w12, #10
    tbz     w12, #31, other_component
    ldrb    w12, [x9]
    cbz     w12, compatible_component
    sub     w11, w11, #1
    cbnz    w11, instance_digit

other_component:
    ldr     x13, [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #48
    b       pooled_input
compatible_component:
    ldr     x13, [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #48
    b       basic_input
.balign 4
expected:
    .ascii "{INSTANCE_NAME_PREFIX}"
"""


def assemble(scratch: Path) -> bytes:
    source, obj, elf, raw = (scratch / name for name in ("pool.s", "pool.o", "pool.elf", "pool.bin"))
    source.write_text(assembly(), encoding="ascii")
    subprocess.run(["aarch64-linux-gnu-as", "-o", obj, source], check=True)
    subprocess.run([
        "aarch64-linux-gnu-ld", "-o", elf, "-e", "start", f"-Ttext=0x{STUB:x}",
        f"--defsym=pooled_input=0x{POOLED_INPUT:x}", f"--defsym=basic_input=0x{BASIC_INPUT:x}", obj,
    ], check=True)
    subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", elf, raw], check=True)
    disassembly = subprocess.check_output(["aarch64-linux-gnu-objdump", "-d", elf], text=True)
    if "96d90 <pooled_input>" not in disassembly or "96eac <basic_input>" not in disassembly:
        raise ValueError("Unexpected branch targets in the input pool guard")
    return raw.read_bytes()


def patch(gated: bytes, payload: bytes) -> bytes:
    if sha256(gated).hexdigest() != GATE_SHA256:
        raise ValueError("The mode-1 last-ranked H.264 gate differs from the verified test library")
    old_branch, = struct.unpack_from("<I", gated, INPUT_BRANCH)
    if old_branch != INPUT_ORIGINAL:
        raise ValueError("Unexpected input pool test at the exact RC9 location")

    # The original and last-ranked libraries use matching vaddr/file offset.
    phoff, = struct.unpack_from("<Q", gated, 32)
    stride, count = struct.unpack_from("<HH", gated, 54)
    headers = [(off, struct.unpack_from("<II6Q", gated, off))
               for off in range(phoff, phoff + stride * count, stride)]
    rx_offset, (_, _, rx_file, rx_addr, _, rx_size, rx_mem, _) = next(
        (off, entry) for off, entry in headers if entry[:2] == (1, 5)
    )
    rx_end = rx_file + rx_size
    next_load = min(entry[2] for _, entry in headers if entry[0] == 1 and entry[2] > rx_file)
    end = STUB + len(payload)
    if (stride != 56 or rx_file != rx_addr or rx_size != rx_mem or not rx_file <= INPUT_BRANCH < rx_end
            or not rx_end <= STUB < end <= next_load or (end - 1) // 4096 != (rx_end - 1) // 4096
            or any(gated[rx_end:end])):
        raise ValueError("The input guard must occupy untouched padding in the original RX page")

    displacement = STUB - INPUT_BRANCH
    if displacement % 4 or not 0 < displacement < 1 << 27:
        raise ValueError("The replacement branch cannot reach its verified RX stub")
    result = bytearray(gated)
    struct.pack_into("<I", result, INPUT_BRANCH, 0x14000000 | (displacement // 4))
    struct.pack_into("<QQ", result, rx_offset + 32, end - rx_file, end - rx_file)
    result[STUB:end] = payload
    return bytes(result)


def stage(system: Path, output: Path) -> None:
    with system.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != SYSTEM_SHA256:
            raise ValueError("Expected the exact installed RC9 R3 System image")
    receipt = output.with_suffix(".so.receipt.json")
    if output.exists() or receipt.exists():
        raise FileExistsError("Choose new plugin and receipt paths")
    mode1 = runpy.run_path(str(Path(__file__).with_name("stage-rc9-h264-mode1.py")))
    original = subprocess.check_output([mode1["DUMP"], "--cat", f"--path={mode1['LIBRARY']}", system])
    with tempfile.TemporaryDirectory(prefix="rc9-h264-input-fallback-") as folder:
        scratch = Path(folder)
        admission = scratch / "admission"
        admission.mkdir()
        gated, _, _ = mode1["patch"](original, mode1["assemble"](admission))
        result = patch(gated, assemble(scratch))
    with output.open("xb") as stream:
        stream.write(result)
    with receipt.open("x", encoding="utf-8") as stream:
        report = {
            "model": "SM-G998B",
            "system_path": mode1["LIBRARY"],
            "source_system_sha256": SYSTEM_SHA256,
            "source_plugin_sha256": mode1["ORIGINAL"],
            "candidate_sha256": sha256(result).hexdigest(),
            "codec2_mode": 1,
            "exact_component": mode1["COMPONENT"],
            "rank": 4294967295,
            "input_allocator_trigger": EXPECTED_ALLOCATOR,
            "input_pool_fallback_applied_to_other_components": False,
            "output_pool_changed": False,
            "ordinary_app_validation": False,
        }
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(receipt.read_text(encoding="utf-8"), end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    stage(**vars(parser.parse_args()))
