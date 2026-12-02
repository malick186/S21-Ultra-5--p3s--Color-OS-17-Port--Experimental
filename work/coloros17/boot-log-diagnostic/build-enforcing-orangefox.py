#!/usr/bin/env python3
"""Build the owner-signed SM-G998B C2 recovery retention candidate offline."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SIGNING = PROJECT / "release-signing"
RAW_HASH = "2aabe8043b1db043d154d700a53ed9df6a90c42d138c94b6d36be89ad499907c"
KERNEL_HASH = "f1d46763cd43b0fc5547adcbb194d15b8596fb62e71b4b0cf8c8f2d03f36a4bf"
PREVIOUS_RECOVERY = "004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd"
VBMETA = "fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221"
STOCK_RECOVERY_PAIR = "5d44781f4e00a06f64e127af98c098cc68f6fb8a8d725352253e79f8c6465a2d"
TRAILER = b"SEANDROIDENFORCE"
PAGE = 4096
KERNEL_BASE = 0xFFFFFFC010080000

# Addresses come from the embedded kallsyms of the exact OrangeFox Image.
ENFORCEMENT_PATCH = (
    # sscanf returned 1 to reach this instruction. Keep that value on the stack.
    ("sel_write_enforce", 0xFFFFFFC010557BB0, 0xB90003FF, 0xB90003E0),
    # Skip the existing permission check and state update only when already enforcing.
    ("sel_write_enforce", 0xFFFFFFC010557BB8, 0x34000268, 0x35000268),
    # Set the boot mode to 1 before the usual normalization and global state store.
    ("selinux_init", 0xFFFFFFC01171C440, 0xB94B2508, 0x52800028),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_pinned(path, expected):
    data = path.read_bytes()
    if sha(data) != expected:
        raise ValueError(f"{path.name} does not match the known SM-G998B C2 input")
    return data


def padded(data, block):
    return data.ljust((len(data) + block - 1) // block * block, b"\0")


def unpack(raw):
    if (raw[:8] != b"ANDROID!" or struct.unpack_from("<II", raw, 36) != (PAGE, 2)
            or struct.unpack_from("<I", raw, 1644)[0] != 1660):
        raise ValueError("Expected the known Android recovery v2 header")
    sizes = [struct.unpack_from("<I", raw, offset)[0] for offset in (8, 16, 24, 1632, 1648)]
    parts, offset = [], PAGE
    for size in sizes:
        part = raw[offset:offset + size]
        encoded = padded(part, PAGE)
        if len(part) != size or raw[offset:offset + len(encoded)] != encoded:
            raise ValueError("Invalid recovery section or padding")
        parts.append(part)
        offset += len(encoded)
    if raw[offset:] != TRAILER:
        raise ValueError("Missing Samsung recovery trailer")
    return parts


def boot_id(parts):
    state = hashlib.sha1()
    for part in parts:
        state.update(part)
        state.update(struct.pack("<I", len(part)))
    return state.digest().ljust(32, b"\0")


def enforce_kernel(kernel):
    if sha(kernel) != KERNEL_HASH:
        raise ValueError("The kernel patch requires the exact trial 2 OrangeFox Image")
    patched = bytearray(kernel)
    changes = []
    for function, address, before, after in ENFORCEMENT_PATCH:
        offset = address - KERNEL_BASE
        if struct.unpack_from("<I", kernel, offset) != (before,):
            raise ValueError(f"Unexpected instruction at {function} {address:#x}")
        struct.pack_into("<I", patched, offset, after)
        changes.append({"function": function, "address": hex(address), "file_offset": hex(offset),
                        "before": f"{before:08x}", "after": f"{after:08x}"})
    restored = bytearray(patched)
    for _, address, before, _ in ENFORCEMENT_PATCH:
        struct.pack_into("<I", restored, address - KERNEL_BASE, before)
    if restored != kernel:
        raise ValueError("Unexpected changes outside the enforcement instructions")
    return bytes(patched), changes


def audit_policy(policy):
    permitted = [
        ("su", "selinuxfs", "file", "open read"),
        ("su", "proc_random", "file", "open read"),
        ("su", "block_device", "blk_file", "getattr open read"),
        ("su", "pstorefs", "dir", "getattr search open read"),
        ("su", "pstorefs", "file", "getattr open read"),
        ("su", "pstorefs", "filesystem", "getattr"),
        ("adbd", "pstorefs", "dir", "getattr search"),
        ("adbd", "pstorefs", "file", "getattr open read"),
        ("adbd", "functionfs", "file", "open read write"),
        ("su", "functionfs", "file", "open read write ioctl"),
        ("su", "adbd", "unix_stream_socket", "listen accept getopt setopt"),
        ("su", "property_socket", "sock_file", "write"),
        ("su", "init", "unix_stream_socket", "connectto"),
        ("su", "ffs_control_prop", "property_service", "set"),
        ("init", "configfs", "file", "open write"),
        ("init", "pstorefs", "filesystem", "mount"),
        ("init", "logd_exec", "file", "relabelto"),
        ("init", "watchdogd_exec", "file", "relabelto"),
        ("init", "adbd_exec", "file", "relabelto"),
        ("init", "system_linker_exec", "file", "relabelto"),
        ("init", "system_linker_config_file", "file", "relabelto"),
        ("recovery", "recovery_config_prop", "property_service", "set"),
        ("hwservicemanager", "hwservicemanager_prop", "property_service", "set"),
        *((name, name, "binder", "set_context_mgr")
          for name in ("servicemanager", "hwservicemanager", "vndservicemanager")),
    ]
    denied = [
        ("su", "selinuxfs", "file", "write"),
        ("su", "block_device", "blk_file", "write"),
        ("su", "pstorefs", "file", "write unlink"),
        ("adbd", "pstorefs", "file", "write unlink"),
        ("adbd", "block_device", "blk_file", "write"),
        ("recovery", "default_prop", "property_service", "set"),
        ("recovery", "recovery", "binder", "set_context_mgr"),
    ]
    queries, expected = [], {}
    for result, groups in (("allowed", permitted), ("denied", denied)):
        for source, target, kind, permissions in groups:
            for permission in permissions.split():
                name = f"{source}/{target}/{kind}/{permission}"
                expected[name] = result
                role = "r" if kind in ("binder", "unix_stream_socket") else "object_r"
                queries.append(f"permit\t{name}\tu:r:{source}:s0\tu:{role}:{target}:s0\t{kind}\t{permission}\n")
    actual = subprocess.check_output(
        [PROJECT / "policy-release/runtime-audit/query-policy", policy],
        input="".join(queries), text=True,
    )
    results = dict(tuple(row.split("\t")[:2]) for row in actual.splitlines())
    if results != expected:
        raise ValueError(f"Unexpected access decisions: {[(k, results.get(k)) for k in expected if results.get(k) != expected[k]]}")
    return results


def update_ramdisk(ramdisk, entries, updates):
    pieces = []
    for member in entries:
        if member.name not in updates:
            pieces.append(ramdisk[member.start:member.end])
            continue
        value = updates[member.name]
        header = bytearray(ramdisk[member.start:member.contents])
        header[54:62] = f"{len(value):08x}".encode()
        if header[:6] == b"070702":
            header[102:110] = f"{sum(value) & 0xffffffff:08x}".encode()
        pieces.append(padded(bytes(header) + value, 4))
    return padded(b"".join(pieces), 512)


def repack(raw, temp):
    parts = unpack(raw)
    if raw[576:608] != boot_id(parts):
        raise ValueError("Recovery boot ID differs from the standard header calculation")
    parts[0], kernel_changes = enforce_kernel(parts[0])
    parser = runpy.run_path(str(SIGNING / "Stage-TwrpOwnerRecovery.py"))["cpio_entries"]
    ramdisk = gzip.decompress(parts[1])
    entries = list(parser(ramdisk))
    files = {row.name: ramdisk[row.contents:row.contents + row.length] for row in entries}
    before, after, editor = (temp / name for name in ("before.policy", "enforcing.policy", "policy-editor"))
    before.write_bytes(files[b"sepolicy"])
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", HERE / "Enforce-RecoveryPolicy.c",
                    "-o", editor, "-Wl,-Bstatic", "-lsepol", "-Wl,-Bdynamic"], check=True)
    domains = subprocess.check_output([editor, before, after], text=True).splitlines()
    subprocess.run([editor, after], check=True)  # Independently parse and require zero permissive domains.
    permissions = audit_policy(after)
    new_policy = after.read_bytes()
    init_path = b"system/etc/init/hw/init.rc"
    init = files[init_path]
    anchor = b"on early-init\n"
    if init.count(anchor) != 1:
        raise ValueError("Recovery init early-init action changed")
    init = init.replace(anchor, anchor + (
        b"    restorecon /system/bin/logd /system/bin/watchdogd /system/bin/adbd /system/bin/linker64\n"
        b"    restorecon /system/etc/ld.config.txt\n"
        b"    restorecon /system/etc/event-log-tags /system/etc/task_profiles.json /vendor/etc/task_profiles.json\n"
        b"    restorecon /system/etc/selinux/plat_service_contexts /system/etc/selinux/plat_hwservice_contexts\n"
        b"    restorecon /vendor/etc/selinux/vendor_hwservice_contexts /vendor/etc/selinux/vndservice_contexts\n"
        b"    restorecon /system/bin/servicemanager /system/bin/hwservicemanager /system/bin/vndservicemanager\n"
        b"    restorecon_recursive /system/lib64\n"
    ))
    property_path = b"plat_property_contexts"
    properties = files[property_path]
    recovery_properties = (
        b"orangefox.super.partition", b"ro.fastbootd.available", b"tw_boot_header_version",
        b"ro.orangefox.boot", b"ro.orangefox.type", b"ro.orangefox.variant", b"ro.orangefox.build",
        b"ro.orangefox.release.version", b"ro.orangefox.boot.header.version",
        b"ro.orangefox.crypto_enabled", b"ro.orangefox.substitute_permissions",
    )
    for name in recovery_properties:
        if name in properties:
            raise ValueError(f"Existing recovery property mapping for {name!r}")
        properties += name + b" u:object_r:recovery_config_prop:s0 exact string\n"
    updates = {b"sepolicy": new_policy, init_path: init, property_path: properties}
    logd_path = b"init.recovery.logd.rc"
    logd = files[logd_path]
    logd_start = b"service logd /system/bin/logd\n"
    if logd.count(logd_start) != 1 or b"socket logd " in logd:
        raise ValueError("Unexpected recovery logd service or control socket")
    updates[logd_path] = logd.replace(logd_start, logd_start + b"    socket logd stream 0666 root root\n")
    for manager in (b"servicemanager", b"hwservicemanager", b"vndservicemanager"):
        path = b"system/etc/init/" + manager + b".rc"
        current = files[path]
        old_context = b"seclabel u:r:recovery:s0"
        if current.count(old_context) != 1:
            raise ValueError(f"Unexpected service label for {manager!r}")
        updates[path] = current.replace(old_context, b"seclabel u:r:" + manager + b":s0")
    for path in (b"file_contexts", b"plat_file_contexts"):
        current = files[path]
        vendor_manager_path = b"/system/bin/vndservicemanager"
        if vendor_manager_path in current:
            raise ValueError("Unexpected duplicate system vndservicemanager file label")
        contexts = (
            vendor_manager_path + b" u:object_r:vndservicemanager_exec:s0\n"
            b"/vendor/etc/selinux/vndservice_contexts u:object_r:vndservice_contexts_file:s0\n"
            b"/vendor/etc/selinux/vendor_hwservice_contexts u:object_r:hwservice_contexts_file:s0\n"
        )
        additions = []
        for line in contexts.splitlines():
            if line.split()[0] not in current:
                additions.append(line + b"\n")
        updates[path] = current + b"".join(additions)
    updated = update_ramdisk(ramdisk, entries, updates)
    parts[1] = gzip.compress(updated, compresslevel=9, mtime=0)
    header = bytearray(raw[:PAGE])
    old_token = b"androidboot.selinux=permissive"
    new_token = b"androidboot.selinux=enforcing"
    first_cmdline = bytes(header[64:576]).rstrip(b"\0")
    if first_cmdline.split().count(old_token) != 1 or any(header[608:1632]):
        raise ValueError("Unexpected recovery header SELinux setting")
    header[64:576] = first_cmdline.replace(old_token, new_token).ljust(512, b"\0")
    struct.pack_into("<I", header, 16, len(parts[1]))
    struct.pack_into("<Q", header, 1636, PAGE + sum(len(padded(p, PAGE)) for p in parts[:3]))
    header[576:608] = boot_id(parts)
    rebuilt = bytes(header) + b"".join(padded(p, PAGE) for p in parts) + TRAILER

    original_parts = unpack(raw)
    checked = unpack(rebuilt)
    if checked != parts or any(checked[i] != original_parts[i] for i in (2, 3, 4)):
        raise ValueError("The patched kernel or original device trees failed readback")
    checked_ramdisk = gzip.decompress(checked[1])
    checked_entries = list(parser(checked_ramdisk))
    if [p.name for p in entries] != [p.name for p in checked_entries]:
        raise ValueError("Ramdisk inventory changed")
    changes = [left.name for left, right in zip(entries, checked_entries, strict=True)
               if ramdisk[left.start:left.end] != checked_ramdisk[right.start:right.end]]
    if set(changes) != updates.keys() or len(changes) != len(updates):
        raise ValueError("Unintended ramdisk changes")
    return rebuilt, {
        "header_selinux_argument": new_token.decode(),
        "permissive_domains_removed": domains,
        "permissive_domains_remaining": 0,
        "kernel_sha256": sha(checked[0]),
        "original_kernel_sha256": KERNEL_HASH,
        "kernel_enforcement_instructions": kernel_changes,
        "ramdisk_sha256": sha(checked[1]),
        "recovery_dtbo_sha256": sha(checked[3]),
        "dtb_sha256": sha(checked[4]),
        "ramdisk_files_changed": sorted(name.decode() for name in changes),
        "recovery_properties_labeled": [name.decode() for name in recovery_properties],
        "sepolicy_sha256": sha(new_policy),
        "selinux_access_checks": permissions,
    }


def sign(raw, avbtool, child_key, temp):
    bootstrap = runpy.run_path(str(SIGNING / "build-recovery-bootstrap.py"))
    proof = runpy.run_path(str(PROJECT / "overlay-build/prove-avb-chain.py"))
    mod = runpy.run_path(str(avbtool))
    avb = mod["Avb"]()
    baseline = SIGNING / "owner-recovery-bootstrap"
    old = read_pinned(baseline / "recovery.img", PREVIOUS_RECOVERY)
    vbmeta = read_pinned(baseline / "vbmeta.img", VBMETA)
    previous, top, result = (temp / name for name in ("previous.img", "vbmeta.img", "recovery.img"))
    previous.write_bytes(old)
    top.write_bytes(vbmeta)
    _, chains, _, _ = proof["require_signed"](mod, avb, top)
    chain, = (item for item in chains if isinstance(item, mod["AvbChainPartitionDescriptor"])
              and item.partition_name == "recovery")
    old_header, descriptors, old_blob, _ = proof["require_signed"](mod, avb, previous)
    key = mod["RSAPublicKey"](str(child_key)).encode()
    if (chain.rollback_index_location != 6 or chain.public_key != key
            or bootstrap["public_from_header"](old_header, old_blob) != key):
        raise ValueError("The existing owner recovery chain requires its original child key")
    desc, = descriptors
    if not isinstance(desc, mod["AvbHashDescriptor"]) or desc.partition_name != "recovery":
        raise ValueError("Unexpected signed recovery descriptor")
    desc.image_size = len(raw)
    desc.digest = hashlib.sha256(desc.salt + raw).digest()
    blob = bootstrap["sign_metadata"](avb, old_header, [desc], child_key)
    signed = bootstrap["put_footer"](mod, raw, blob, len(old))
    result.write_bytes(signed)
    new_header, _, _, _ = proof["require_signed"](mod, avb, result)
    bootstrap["verify_envelope_invariants"](old_header, new_header)
    verification = subprocess.check_output(
        ["python3", avbtool, "verify_image", "--image", result, "--key", child_key], text=True)
    if "Successfully verified sha256 hash" not in verification:
        raise ValueError("AOSP AVB verification did not confirm the signed recovery digest")
    return signed, vbmeta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    raw = read_pinned(SIGNING / "owner-recovery/owner-recovery.raw.img", RAW_HASH)
    read_pinned(PROJECT / "recovery-path/SM-G998B-G998BXXSJHZC2-stock-recovery-vbmeta-AP.tar",
                STOCK_RECOVERY_PAIR)
    with tempfile.TemporaryDirectory(prefix="p3s-enforcing-orangefox-") as path:
        temp = Path(path)
        updated, audit = repack(raw, temp)
        recovery, vbmeta = sign(updated, args.avbtool, PROJECT / "owner-signing/child.pem", temp)
        args.output.mkdir()
        for name, data in (("recovery.img", recovery), ("vbmeta.img", vbmeta)):
            (args.output / name).write_bytes(data)
        archive = args.output / "SM-G998B-C2-OrangeFox-enforcing-startup-fix-AP.tar"
        with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
            for name in ("recovery.img", "vbmeta.img"):
                tar.add(args.output / name, arcname=name, recursive=False)
        with tarfile.open(archive, "r:") as tar:
            if tar.getnames() != ["recovery.img", "vbmeta.img"] or any(
                not member.isfile() or sha(tar.extractfile(member).read()) != sha(data)
                for member, data in zip(tar.getmembers(), (recovery, vbmeta), strict=True)
            ):
                raise ValueError("AP archive contents failed readback")
        receipt = {
            "model": "SM-G998B", "bootloader": "G998BXXSJHZC2",
            "recovery_sha256": sha(recovery), "vbmeta_sha256": sha(vbmeta),
            "ap_tar_sha256": sha(archive.read_bytes()),
            "stock_recovery_pair_sha256": STOCK_RECOVERY_PAIR,
            "top_vbmeta_reused_byte_for_byte": True,
            "owner_recovery_signature_verified": True,
            "handset_boot_verified": False,
            **audit,
        }
        (args.output / "build-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
