#!/usr/bin/env python3
"""Exercise the exact patched RC9 H.264 branch and continuations in AArch64 QEMU."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


PATCH = runpy.run_path(str(Path(__file__).with_name("stage-rc9-exynos-h264-input-fallback.py")))
CANDIDATE = "6f0697d58ed0b172f3854fdc3a187a7f02de23795d2616477aa8bc6be1ac8ec0"
DECODER = "c2.exynos.h264.decoder"
VECTORS = (
    (DECODER + "#0", 19, 1, False),
    (DECODER + "#1", 19, 1, False),
    (DECODER + "#98", 19, 1, False),
    (DECODER + "#996", 19, 1, False),
    (DECODER + "#999", 19, 1, False),
    (DECODER + "#002", 19, 1, False),
    (DECODER + "#0", 19, 3, False),
    (DECODER + "#0", 18, 1, True),
    (DECODER + "#0", 20, 1, True),
    (DECODER + "#0", 0, 1, True),
    (DECODER + "#0", 19, 0, False),
    ("c2.android.avc.decoder#4", 19, 2, False),
    ("c2.android.avc.decoder#4", 19, 1, True),
    ("c2.exynos.h264.encoder#42", 19, 1, True),
    ("c2.exynos.hevc.decoder#4", 19, 1, True),
    (DECODER + ".secure#5", 19, 1, True),
    (DECODER, 19, 1, True),
    (DECODER + "#", 19, 1, True),
    (DECODER + "##1", 19, 1, True),
    (DECODER + "#a", 19, 1, True),
    (DECODER + "#-1", 19, 1, True),
    (DECODER + "#4a", 19, 1, True),
    (DECODER + "#1#0", 19, 1, True),
    (DECODER + "#1000", 19, 1, True),
    (None, 19, 1, True),
)


def assembly(branch, payload):
    names = []
    table = []
    for index, (name, allocator, mask, pooled) in enumerate(VECTORS):
        if name is not None:
            names.append(f"name_{index}: .asciz {json.dumps(name)}")
        symbol = f"name_{index}" if name is not None else "0"
        table.append(f"    .quad {symbol}, {allocator}, {mask}, {int(pooled)}")
    return f"""
.section .input,"ax"
input_branch:
    .byte {','.join(map(str, branch))}
.section .pooled,"ax"
    mov x24, #1
    b check
.section .basic,"ax"
    mov x24, #0
    b check
.section .stub,"ax"
    .byte {','.join(map(str, payload))}
.section .entry,"ax"
.global _start
_start:
    adr x19, channel
    adr x20, vectors
    mov x21, #1
    mov x22, #0xa0000000
    mov x23, sp
again:
    ldr x6, [x20]
    str x6, [x19, #{PATCH['NAME_OFFSET']}]
    ldp x0, x8, [x20, #8]
    mov x9, #9
    mov x10, #10
    mov x11, #11
    mov x12, #12
    mov x13, #13
    msr nzcv, x22
    b input_branch
check:
    mrs x6, nzcv
    eor x6, x6, x22
    cbnz x6, fails
    mov x6, sp
    eor x6, x6, x23
    cbnz x6, fails
    ldp x6, x7, [x20, #8]
    eor x6, x6, x0
    eor x7, x7, x8
    orr x6, x6, x7
    cbnz x6, fails
    mov x6, #9
    eor x6, x6, x9
    cbnz x6, fails
    mov x6, #10
    eor x6, x6, x10
    cbnz x6, fails
    mov x6, #11
    eor x6, x6, x11
    cbnz x6, fails
    mov x6, #12
    eor x6, x6, x12
    cbnz x6, fails
    mov x6, #13
    eor x6, x6, x13
    cbnz x6, fails
    ldr x6, [x20, #24]
    eor x6, x6, x24
    cbnz x6, fails
    add x20, x20, #32
    add x21, x21, #1
    cmp x21, #{len(VECTORS)}
    b.ls again
    mov x0, #0
    b done
fails:
    mov x0, x21
done:
    mov x8, #93
    svc #0
.section .names,"a"
{chr(10).join(names)}
.balign 8
vectors:
{chr(10).join(table)}
.section .channel,"aw",%nobits
.balign 8
channel: .space 320
"""


def check(plugin, qemu):
    data = plugin.read_bytes()
    if sha256(data).hexdigest() != CANDIDATE:
        raise ValueError("Expected the exact component-specific candidate library")
    branch, stub = PATCH["INPUT_BRANCH"], PATCH["STUB"]
    with tempfile.TemporaryDirectory(prefix="rc9-arm64-pool-check-") as folder:
        scratch = Path(folder)
        expected_stub = PATCH["assemble"](scratch)
        payload = data[stub:stub + len(expected_stub)]
        if payload != expected_stub:
            raise ValueError("Candidate bytes differ from the verified input guard assembly")
        source, spec, obj, elf = (scratch / name for name in ("check.s", "check.ld", "check.o", "check.elf"))
        source.write_text(assembly(data[branch:branch + 4], payload), encoding="ascii")
        spec.write_text(f"""
ENTRY(_start)
SECTIONS {{
    .input 0x{branch:x} : {{ *(.input) }}
    .pooled 0x{PATCH['POOLED_INPUT']:x} : {{ *(.pooled) }}
    .basic 0x{PATCH['BASIC_INPUT']:x} : {{ *(.basic) }}
    .stub 0x{stub:x} : {{ *(.stub) }}
    .entry 0x400000 : {{ *(.entry) }}
    .names : {{ *(.names) }}
    . = ALIGN(0x10000);
    .channel : {{ *(.channel) }}
}}
""", encoding="ascii")
        subprocess.run(["aarch64-linux-gnu-as", "-o", obj, source], check=True)
        subprocess.run(["aarch64-linux-gnu-ld", "-T", spec, "-o", elf, obj], check=True)
        status = subprocess.run([qemu, elf], timeout=20).returncode
        if 1 <= status <= len(VECTORS):
            raise ValueError(f"Machine branch or register preservation failed on {VECTORS[status - 1]!r}")
        if status:
            raise ValueError(f"QEMU could not run the machine-code test, exit {status}")
    return {"plugin_sha256": CANDIDATE, "machine_code_vectors_passed": len(VECTORS),
            "preserved": ["x0", "x8", "x9", "x10", "x11", "x12", "x13", "SP", "NZCV"],
            "system_or_ordinary_app_validation": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    print(json.dumps(check(**vars(parser.parse_args())), indent=2))
