#!/usr/bin/env python3
"""Boot a signed OrangeFox image on generic ARM64 hardware and save its init log."""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
PROBE = runpy.run_path(str(HERE / "verify-orangefox-kernel.py"))
TOOLS = PROJECT / "first-boot-audit/qemu-work/package/usr"
ENFORCEMENT_ADDRESS = "0xffffffc011b851f0"
KNOWN_KERNELS = {
    "f1d46763cd43b0fc5547adcbb194d15b8596fb62e71b4b0cf8c8f2d03f36a4bf",
    "2fc791c2fe3294c54d766cb35ad5b73aaf3afaf22fe805cd2e0dc002fe58ed14",
}
CMDLINE = (
    "console=ttyAMA0 earlycon=pl011,0x09000000 rootfstype=ramfs rdinit=/init "
    "loglevel=7 audit=1 printk.devkmsg=on panic=1 nokaslr "
    "initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt,ems_init,ems_init.cfi_jt "
    "androidboot.mode=recovery androidboot.hardware=exynos2100 androidboot.selinux=enforcing "
    "androidboot.verifiedbootstate=orange androidboot.serialno=P3SVIRTUAL"
)


def read_mode(path, audit_file=None):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(path))
        with client.makefile("rwb") as stream:
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise ValueError("Expected a QEMU monitor greeting")

            def command(name, arguments=None):
                request = {"execute": name}
                if arguments is not None:
                    request["arguments"] = arguments
                stream.write(json.dumps(request).encode() + b"\n")
                stream.flush()
                while reply := stream.readline():
                    reply = json.loads(reply)
                    if "return" in reply:
                        return reply["return"]
                    if "error" in reply:
                        raise ValueError(reply["error"])
                raise EOFError("QEMU monitor closed")

            command("qmp_capabilities")
            def monitor(expression):
                return command("human-monitor-command", {"command-line": expression}).strip()

            result = monitor("xp /1wx 0x41b851f0")
            if audit_file is not None:
                pointer_line = monitor("xp /1gx 0x41b7da50")
                location = re.search(r":\s+(0x[0-9a-f]+)", pointer_line)
                if location is not None:
                    pointer = int(location[1], 16)
                    for base in (0xffffff8000000000, 0xffffffc000000000):
                        physical = pointer - base + 0x40000000
                        if 0x40000000 <= physical < 0xc0000000:
                            monitor(f'pmemsave {physical:#x} 262144 "{audit_file}"')
                            break
                result += f"\nAVC ring pointer: {pointer_line}"
            return result


def probe_policy(policy, temp):
    source = temp / "guest-policy.c"
    source.write_text(r"""
#define main original_main
#include "Enforce-RecoveryPolicy.c"
#undef main
int main(int argc, char **argv) {
    if (argc != 3) return 1;
    policydb_t policy;
    policy_file_t stream;
    if (policydb_init(&policy) < 0) return 1;
    policy_file_init(&stream);
    stream.type = PF_USE_STDIO;
    stream.fp = fopen(argv[1], "rb");
    if (!stream.fp || policydb_read(&policy, &stream, 0) < 0) return 1;
    fclose(stream.fp);
    sepol_set_policydb(&policy);
    const char *const services[] = {"init", "recovery", "adbd", "su", "logd",
        "servicemanager", "hwservicemanager", "vndservicemanager"};
    for (size_t i = 0; i < sizeof(services) / sizeof(*services); i++) {
        if (grant(&policy, services[i], "kmsg_device", "chr_file", "open write append") < 0 ||
            grant(&policy, services[i], "kmsg_debug_device", "chr_file", "open write append") < 0)
            return 1;
    }
    if (grant(&policy, "recovery", "logdr_socket", "sock_file", "write") < 0 ||
        grant(&policy, "recovery", "logd", "unix_stream_socket", "connectto") < 0 ||
        grant(&policy, "adbd", "logdw_socket", "sock_file", "write") < 0 ||
        grant(&policy, "adbd", "logd", "unix_dgram_socket", "sendto") < 0 ||
        grant(&policy, "su", "logd", "unix_dgram_socket", "sendto") < 0)
        return 1;
    stream.fp = fopen(argv[2], "wb");
    if (!stream.fp || policydb_write(&policy, &stream) < 0) return 1;
    return fclose(stream.fp);
}
""")
    editor, old, new = (temp / name for name in ("guest-policy", "original.policy", "guest.policy"))
    old.write_bytes(policy)
    subprocess.run(["cc", "-I", HERE, source, "-o", editor,
                    "-Wl,-Bstatic", "-lsepol", "-Wl,-Bdynamic"], check=True)
    subprocess.run([editor, old, new], check=True)
    return new.read_bytes()


def probe_ramdisk(compressed, temp):
    recipe = PROBE["RECIPE"]
    cpio = runpy.run_path(str(PROJECT / "release-signing/Stage-TwrpOwnerRecovery.py"))["cpio_entries"]
    original = gzip.decompress(compressed)
    entries = list(cpio(original))
    path = b"system/etc/init/hw/init.rc"
    files = {entry.name: original[entry.contents:entry.contents + entry.length] for entry in entries}
    rc = files[path].replace(b"on early-init\n", b"on early-init\n    symlink /dev/kmsg /dev/kmsg_debug\n")
    adbd = rc.index(b"    seclabel u:r:adbd:s0")
    rc = rc[:adbd] + b"    stdio_to_kmsg\n" + rc[adbd:]
    rc += b"""
service fox_guest_probe /system/bin/sh -c "exec >/dev/kmsg 2>&1; echo FOX_GUEST_PROBE; /system/bin/toybox cat /sys/fs/selinux/enforce; /system/bin/toybox sleep 6; /system/bin/getprop init.svc.adbd; /system/bin/logcat -d -b main -b system -b crash -t 150"
    seclabel u:r:recovery:s0
    stdio_to_kmsg
    oneshot
    disabled

on boot
    start fox_guest_probe
"""
    updates = {path: rc, b"sepolicy": probe_policy(files[b"sepolicy"], temp)}
    for name in (b"servicemanager", b"hwservicemanager", b"vndservicemanager"):
        service_path = b"system/etc/init/" + name + b".rc"
        updates[service_path] = files[service_path].replace(b"    seclabel ", b"    stdio_to_kmsg\n    seclabel ")
    return gzip.compress(recipe["update_ramdisk"](original, entries, updates), mtime=0)


def boot(image, log_path, probe=False):
    if log_path.exists():
        raise FileExistsError(log_path)
    kernel, ramdisk, *_ = PROBE["boot_sections"](image.read_bytes())
    if PROBE["RECIPE"]["sha"](kernel) not in KNOWN_KERNELS:
        raise ValueError("The QEMU probe addresses are specific to the reviewed OrangeFox kernels")
    libs = TOOLS / "lib/x86_64-linux-gnu"
    env = {**os.environ, "LD_LIBRARY_PATH": str(libs), "QEMU_MODULE_DIR": str(libs / "qemu")}
    with tempfile.TemporaryDirectory(prefix="p3s-fox-guest-") as temp:
        temp = Path(temp)
        if probe:
            ramdisk = probe_ramdisk(ramdisk, temp)
        guest_kernel, guest_ramdisk, monitor = temp / "Image", temp / "ramdisk", temp / "monitor"
        guest_kernel.write_bytes(kernel)
        guest_ramdisk.write_bytes(ramdisk)
        command = [
            TOOLS / "bin/qemu-system-aarch64", "-L", TOOLS / "share/qemu", "-machine", "virt,accel=tcg",
            "-cpu", "neoverse-n1", "-smp", "1", "-m", "2048", "-nodefaults", "-display", "none",
            "-monitor", "none", "-qmp", f"unix:{monitor},server=on,wait=off", "-serial", "stdio",
            "-no-reboot", "-nic", "none", "-kernel", guest_kernel, "-initrd", guest_ramdisk, "-append", CMDLINE,
        ]
        guest_log = temp / "console.log"
        with guest_log.open("xb") as log:
            log.write(f"QEMU command line: {CMDLINE}\nGuest-only startup probe: {probe}\n".encode())
            log.flush()
            child = subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT)
            mode = "The guest did not reach recovery and adbd startup."
            try:
                deadline = time.monotonic() + 130
                ready_at = None
                while child.poll() is None and time.monotonic() < deadline:
                    content = guest_log.read_bytes()
                    if b"starting service 'recovery'" in content and b"starting service 'adbd'" in content:
                        if ready_at is None:
                            mode = read_mode(monitor)
                            ready_at = time.monotonic()
                        elif time.monotonic() - ready_at > (18 if probe else 10):
                            if probe:
                                mode = read_mode(monitor, temp / "avc.bin")
                            break
                    time.sleep(1)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            log.write(f"\nGuest SELinux global at {ENFORCEMENT_ADDRESS}: {mode}\n".encode())
            ring = temp / "avc.bin"
            if ring.exists():
                for row in re.findall(rb"[^\0\n]{8,}", ring.read_bytes()):
                    if b"avc:" in row:
                        log.write(row + b"\n")
            print(mode)
        with log_path.open("xb") as output:
            output.write(guest_log.read_bytes())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("signed_recovery", type=Path)
    cli.add_argument("log", type=Path)
    cli.add_argument("--probe", action="store_true", help="Instrument the in-memory guest ramdisk")
    args = cli.parse_args()
    boot(args.signed_recovery, args.log, args.probe)
