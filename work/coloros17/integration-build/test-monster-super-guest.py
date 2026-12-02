#!/usr/bin/env python3
"""Test device-only metadata edits with the real updater in an isolated ARM64 guest."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
QEMU = PROJECT / "first-boot-audit/qemu-work/package/usr"
UPDATER_HASH = "28378c9dcae8a0e6035e5f90e66c2a128eab3cce2982e43aa33424542507664a"
RECOVERY_HASH = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"


def operations(table, commands, marker, payload=None):
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("dynamic_partitions_op_list", table)
        archive.writestr("META-INF/com/google/android/updater-script", (
            commands[0]
            +
            'assert(update_dynamic_partitions(package_extract_file("dynamic_partitions_op_list")));\n'
            + commands[1]
            +
            f'ui_print("{marker}");\n'
        ))
        for name, contents in (payload or {}).items():
            archive.writestr(name, contents)
    return stream.getvalue()


def test(updater_path, recovery_path, results, rc7, log, engineering=False):
    updater, recovery = (item.read_bytes() for item in (updater_path, recovery_path))
    if (sha256(updater).hexdigest(), sha256(recovery).hexdigest()) != (UPDATER_HASH, RECOVERY_HASH):
        raise ValueError("Expected the measured updater and the exact owner TWRP partition")
    probe = runpy.run_path(str(PROJECT / "boot-log-diagnostic/verify-orangefox-kernel.py"))
    kernel, *_ = probe["boot_sections"](recovery)
    guest = runpy.run_path(str(HERE / "test-monster-manifest-guest.py"))
    member = guest["member"]
    partition = "my_engineering" if engineering else "my_manifest"
    if engineering:
        trial = json.loads((results / "engineering-layout.json").read_text())
        baseline, delta = ((results / name).read_bytes() for name in ("before.metadata", "after.metadata"))
        start, count = trial["donor_extent"]
        donor_sha = trial["donor_sha256"]
        if (sha256(baseline).hexdigest(), sha256(delta).hexdigest()) != (
                trial["before_metadata_sha256"], trial["after_metadata_sha256"]):
            raise ValueError("Engineering metadata fixtures differ from their receipt")
    else:
        baseline = (results / "OFFLINE-baseline.metadata").read_bytes()
        delta = (results / "OFFLINE-monster-plus-my_manifest.metadata").read_bytes()
        start, count = 19909632, 848
        donor_sha = "fb5d2252df926d340cede14b625efa0ec52985466a3c302b0a3124b2d57aa519"
    if baseline[:4] != b"gDla" or baseline[4096:4100] != b"0PLA" or delta[:4096] != baseline[:4096]:
        raise ValueError("Unexpected synthesized metadata fixtures")
    slot = baseline[4096:].ljust(4096, b"\0")
    super_prefix = bytearray(147456)
    super_prefix[4096:8192] = super_prefix[8192:12288] = baseline[:4096]
    super_prefix[12288:16384] = super_prefix[143360:] = slot
    with ZipFile(rc7) as archive:
        payload = {f"{partition}.{suffix}": archive.read(f"{partition}.{suffix}")
                   for suffix in ("transfer.list", "new.dat.br", "patch.dat")}
    donor = (results / f"{partition}.img").read_bytes()
    if len(donor) != count * 512 or sha256(donor).hexdigest() != donor_sha:
        raise ValueError("Unexpected expected donor image")
    write = (f'assert(block_image_update(map_partition("{partition}"), '
             f'package_extract_file("{partition}.transfer.list"), "{partition}.new.dat.br", "{partition}.patch.dat"));\n')
    unmap = f'assert(unmap_partition("{partition}"));\n'
    updates = {
        "add.zip": operations(f"add {partition} group_basic\nresize {partition} {len(donor)}\n", ("", write),
                              "P3S_GUEST_ADD_OK", payload),
        "rollback.zip": operations(f"remove {partition}\n", (unmap, ""), "P3S_GUEST_ROLLBACK_OK"),
        "baseline.table": baseline[4096:], "delta.table": delta[4096:], "super": super_prefix, "donor.img": donor,
    }
    log = log or results / "monster-super-updater-guest.log"
    with tempfile.TemporaryDirectory(prefix="p3s-monster-super-") as folder:
        work = Path(folder)
        init, image, cpio = (work / name for name in ("init", "Image", "initramfs.cpio"))
        subprocess.run(["aarch64-linux-gnu-gcc", "-O2", "-static", "-Wall", "-Wextra", "-Werror",
                        f"-DDONOR_START_SECTOR={start}", f"-DDONOR_BYTES={len(donor)}",
                        f"-DRETAIN_MANIFEST={int(engineering)}",
                        "-o", init, HERE / "MonsterSuperGuest.c"], check=True)
        image.write_bytes(kernel)
        cpio.write_bytes(b"".join((
            *(member(path, stat.S_IFDIR | 0o755) for path in ("dev", "proc", "sys", "tmp", "cache", "cache/recovery", "etc")),
            member("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1),
            member("init", stat.S_IFREG | 0o755, init.read_bytes()),
            member("update-binary", stat.S_IFREG | 0o755, updater),
            *(member(path, stat.S_IFREG | 0o600, data) for path, data in updates.items()),
            member("TRAILER!!!", 0),
        )))
        lib = QEMU / "lib/x86_64-linux-gnu"
        env = {**os.environ, "LD_LIBRARY_PATH": str(lib), "QEMU_MODULE_DIR": str(lib / "qemu")}
        args = [QEMU / "bin/qemu-system-aarch64", "-L", QEMU / "share/qemu", "-machine", "virt,accel=tcg",
                "-cpu", "neoverse-n1", "-smp", "1", "-m", "2048", "-nodefaults", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none", "-kernel", image,
                "-initrd", cpio, "-append", "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init "
                "rootfstype=ramfs loglevel=6 panic=1 "
                "initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt,ems_init,ems_init.cfi_jt"]
        with log.open("wb") as stream:
            subprocess.run(args, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=55, check=True)
    evidence = log.read_bytes()
    if b"P3S_MONSTER_SUPER_OK" not in evidence or b"P3S_GUEST_DONOR_MATCH" not in evidence or b"P3S_MONSTER_SUPER_FAIL" in evidence:
        raise ValueError(f"The exact updater did not complete the metadata round trip. See {log}")
    print(f"The exact updater wrote {partition}, preserved the existing extents, and restored both baseline metadata copies.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("updater", type=Path)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("results", type=Path)
    parser.add_argument("rc7", type=Path)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--engineering", action="store_true")
    args = parser.parse_args()
    test(args.updater, args.recovery, args.results, args.rc7, args.log, args.engineering)
