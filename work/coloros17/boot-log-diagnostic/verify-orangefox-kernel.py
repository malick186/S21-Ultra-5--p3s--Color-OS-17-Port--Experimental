#!/usr/bin/env python3
"""Compare the signed OrangeFox builds and execute the changed ARM64 instructions."""

import argparse
import json
import os
from pathlib import Path
import runpy
from struct import unpack_from
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
RECIPE = runpy.run_path(str(HERE / "build-enforcing-orangefox.py"))
PROJECT = HERE.parent
OUTPUTS = PROJECT.parents[1] / "outputs/SM-G998B-boot-log-diagnostic"
OLD_RECOVERY = "f0f575d1a17b4b1d656a816076db996e4412d6d707360b49f994eef69640ffeb"


def boot_sections(signed):
    if signed[-64:-60] != b"AVBf":
        raise ValueError("Recovery AVB footer is missing")
    raw_size = unpack_from(">Q", signed, len(signed) - 64 + 12)[0]
    return RECIPE["unpack"](signed[:raw_size])


def assembly(original, updated):
    def instruction(kernel, offset):
        return f".inst 0x{unpack_from('<I', kernel, offset)[0]:08x}"

    checks, code, evidence = [], [], []
    for name, kernel in (("before", original), ("after", updated)):
        code.extend([
            f"{name}_initial:",
            instruction(kernel, 0x169C440),
            instruction(kernel, 0x169C470),
            instruction(kernel, 0x169C474),
            "mov w0, w8",
            "ret",
            f"{name}_write:",
            *(instruction(kernel, offset) for offset in (0x4D7BB0, 0x4D7BB4, 0x4D7BB8)),
            # Stand-ins for the permission-checked update and no-op successors.
            "mov w12, #1",
            f"b {name}_result",
            f".org {name}_write + 0x54",
            "mov w12, #0",
            f"{name}_result:",
            "ldr w2, [sp]",
            "mov w0, w12",
            "ret",
        ])
        for boot_value in (0, 1):
            expected = boot_value if name == "before" else 1
            checks.extend([
                "adr x8, mode",
                f"mov w11, #{boot_value}",
                "str w11, [x8, #0xb24]",
                f"bl {name}_initial",
                f"cmp w0, #{expected}",
                "b.ne fail",
            ])
            evidence.append({"image": name, "boot_input": boot_value, "expected_init_mode": expected})
        for current in (0, 1):
            for requested in (0, 1):
                target = 0 if name == "before" else 1
                change = int(current != target)
                checks.extend([
                    "adr x22, mode",
                    f"mov w11, #{current}",
                    "str w11, [x22, #0x1f0]",
                    f"mov w11, #{requested}",
                    "str w11, [sp]",
                    "mov w0, #1",  # Successful sscanf result.
                    f"bl {name}_write",
                    f"cmp w0, #{change}",
                    "b.ne fail",
                    f"cmp w2, #{target}",
                    "b.ne fail",
                ])
                evidence.append({"image": name, "current_mode": current, "write_input": requested,
                                 "expected_clamped_value": target, "expected_update_branch": bool(change)})
    source = [
        ".text", ".globl _start", "_start:", "adr x9, stack_end", "sub sp, x9, #16",
        *checks, "mov x2, #0", "b finish", "fail:", "mov x2, #1",
        "finish:", "sub sp, sp, #32", "mov x3, #0x26", "movk x3, #2, lsl #16",
        "stp x3, x2, [sp]", "mov x1, sp", "mov x0, #0x20", "hlt #0xf000",
        *code, ".bss", ".align 4", "mode:", ".skip 0xc00", ".skip 0x100",
        "stack_end:", "",
    ]
    return "\n".join(source), evidence


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("clang", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    receipt = json.loads((args.output / "build-receipt.json").read_text())
    prior = RECIPE["read_pinned"](OUTPUTS / "enforcing-orangefox/recovery.img", OLD_RECOVERY)
    candidate = RECIPE["read_pinned"](args.output / "recovery.img", receipt["recovery_sha256"])
    original, updated = boot_sections(prior), boot_sections(candidate)
    expected, _ = RECIPE["enforce_kernel"](original[0])
    if updated != [expected, *original[1:]]:
        raise ValueError("Signed recovery differs from trial 2 outside the three intended kernel instructions")
    source, checks = assembly(original[0], updated[0])
    qemu = PROJECT / "first-boot-audit/qemu-work/package/usr"
    libs = qemu / "lib/x86_64-linux-gnu"
    env = {**os.environ, "LD_LIBRARY_PATH": str(libs), "QEMU_MODULE_DIR": str(libs / "qemu")}
    with tempfile.TemporaryDirectory(prefix="p3s-enforcement-qemu-") as folder:
        experiment = Path(folder)
        asm, executable = experiment / "verify.S", experiment / "verify.elf"
        asm.write_text(source)
        subprocess.run([args.clang, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                        "-Wl,-Ttext=0x40080000", "-o", executable, asm], check=True)
        subprocess.run([qemu / "bin/qemu-system-aarch64", "-L", qemu / "share/qemu", "-M", "virt",
                        "-cpu", "cortex-a57", "-m", "128", "-nodefaults", "-display", "none", "-serial", "none",
                        "-monitor", "none", "-semihosting-config", "enable=on,target=native",
                        "-kernel", executable], env=env, check=True, timeout=20)
    result = {
        "original_recovery_sha256": OLD_RECOVERY,
        "recovery_sha256": receipt["recovery_sha256"],
        "ramdisk_and_device_trees_match_trial_2": True,
        "emulated_exact_instruction_fragments": True,
        "scope": "Isolated ARM64 instruction fragments. Permission check and no-op successors are modeled. "
                 "No full OrangeFox boot or device behavior was emulated.",
        "passed_cases": checks,
    }
    with (args.output / "kernel-emulation-proof.json").open("x", encoding="utf-8") as proof:
        json.dump(result, proof, indent=2)
        proof.write("\n")
    print(f"Passed {len(checks)} ARM64 mode tests and byte-compared both signed images.")


if __name__ == "__main__":
    main()
