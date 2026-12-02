#!/usr/bin/env python3
"""Mount the exact donor filesystem read-only under Monster's original kernel in QEMU."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
QEMU = PROJECT / "first-boot-audit/qemu-work/package/usr"
READY = b"P3S_MONSTER_EROFS_OK"


def member(name, mode, data=b"", major=0, minor=0):
    name = name.encode() + b"\0"
    fields = (0, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0)
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
    encoded = header + name
    return encoded + b"\0" * (-len(encoded) % 4) + data + b"\0" * (-len(data) % 4)


def boot(archive, clang, output):
    plan = runpy.run_path(str(HERE / "build-monster-baseline.py"))
    helper = runpy.run_path(str(PROJECT / "release-signing/Stage-C2BootDelivery.py"))
    with ZipFile(archive) as source:
        image = source.read("boot.img")
    if sha256(image).hexdigest() != helper["CONTROL"]["boot"] or image[:8] != b"ANDROID!":
        raise ValueError("Expected the original handset-tested Monster BOOT")
    kernel_len = struct.unpack_from("<I", image, 8)[0]
    donor = (output / "my_manifest.img").read_bytes()
    if sha256(donor).hexdigest() != plan["DONOR"]:
        raise ValueError("Unexpected ColorOS donor image")
    log = output / "monster-guest-mount.log"
    with tempfile.TemporaryDirectory(prefix="p3s-monster-guest-") as folder:
        work = Path(folder)
        init, kernel, cpio = (work / name for name in ("init", "Image", "initramfs.cpio"))
        subprocess.run([clang, "--target=aarch64-none-elf", "-fuse-ld=lld", "-O2", "-static",
                        "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-Wall", "-Wextra", "-Werror",
                        "-Wl,-e,_start", "-o", init, HERE / "MonsterManifestGuest.c"], check=True)
        kernel.write_bytes(image[4096:4096 + kernel_len])
        cpio.write_bytes(b"".join((
            member("dev", stat.S_IFDIR | 0o755),
            member("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1),
            member("mnt", stat.S_IFDIR | 0o755),
            member("init", stat.S_IFREG | 0o755, init.read_bytes()),
            member("my_manifest.img", stat.S_IFREG | 0o444, donor),
            member("TRAILER!!!", 0),
        )))
        lib = QEMU / "lib/x86_64-linux-gnu"
        env = {**os.environ, "LD_LIBRARY_PATH": str(lib), "QEMU_MODULE_DIR": str(lib / "qemu")}
        args = [QEMU / "bin/qemu-system-aarch64", "-L", QEMU / "share/qemu", "-machine", "virt,accel=tcg",
                "-cpu", "neoverse-n1", "-smp", "1", "-m", "2048", "-nodefaults", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none", "-kernel", kernel,
                "-initrd", cpio, "-append", "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init "
                "rootfstype=ramfs loglevel=6 panic=1 "
                "initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt,ems_init,ems_init.cfi_jt"]
        with log.open("wb") as stream:
            try:
                subprocess.run(args, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=55)
            except subprocess.TimeoutExpired:
                pass
    evidence = log.read_bytes()
    if evidence.count(READY) != 1 or b"P3S_MONSTER_EROFS_FAIL" in evidence:
        raise ValueError(f"The Monster kernel did not complete the donor mount check. See {log}")
    proof = {
        "monster_boot_sha256": sha256(image).hexdigest(),
        "monster_kernel_sha256": sha256(image[4096:4096 + kernel_len]).hexdigest(),
        "donor_my_manifest_sha256": sha256(donor).hexdigest(),
        "read_only_mount_verified": True,
        "donor_build_prop_read_verified": True,
        "write_open_returned_erofs": True,
        "log_sha256": sha256(evidence).hexdigest(),
        "scope": "Generic ARM64 guest with a minimal init. No handset or Android framework boot test.",
    }
    (output / "guest-mount-verification.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Monster's original kernel mounted the exact donor EROFS image read-only.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("monster_zip", type=Path)
    cli.add_argument("clang", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    boot(args.monster_zip, args.clang, args.output)
