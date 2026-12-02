#!/usr/bin/env python3
"""Build paired, owner-signed single-partition update and rollback ZIPs for RC9."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
BASE = "79ffdb2ad3220a855182c350a368d12ea54c0b6c4276db634b0faec89bd37b5a"
CACHE_BASE = "519bc7a87e161964ac1daaf761264fb8f234c8f66aa0cbfd7bbefb27f5e62446"
DAEMON_LOG_BASE = "54c257d45b9e3b102eab56c99f52019159b409de66df3c9f8610d8edac08af46"
TEE_NODES_BASE = "3fc60db4db02f938d3a3e9600fc3200de2603958754e1965d9f91d49ffbc8259"
ODM = "3f9e7c60f4f547bfb2fffd8d3692ab142b109b51229ff97a07a53650ab579029"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
BYTES = 1728868352
HELPER = "p3s-rc9-tee-trace-check.sh"
DALVIK_VENDOR = "f7d37a2cc86f7e36b74589c435977a80e9fd98408f7fc5ad18cf77bb1d33073a"
DALVIK_SYSTEM = "395c19b0bd242c4d9ccc8b7aef7e2b8cfd10f499d76cbf70caacd8084c5f31e1"
APEX_ODM = "d9db0a6178cc4e4172d3949c149789ebc0b2a23abb586ef6ea3d3a72a8a87420"
FULL_LOG_VENDOR = "97156e19b1a6feb5fb4608daabc065af0b68ea9adc40d88384d0d5fe0490d95a"
MEMFD_SYSTEM = "2645ec54ac6c505b888a9acff5125f700ae2c9ca3c1a526e6e6ffc5eda2677c2"
SF_TRACE_VENDOR = "bbfa1cb579e5ba0ec67ac8572c1afa3a28c03bf104b9a195d328ee5d4b6dfc5e"
SF_SIGNULL_ODM = "6279bfcd05608b00606a709f49180ea01e6493006df716af6b5ebb335fa48b86"
SF_GPU_SYSTEM = "e78b3d96bbc5a07f17df4a3118f866a917a194661256397a2f0a5ca3d5ba23bb"
MALI_NODE_VENDOR = "539cfce4d97396ac8f538cd65261a39967c7c5a292e843a71df54bbf3185cf75"
AUDIO_USB_SYSTEM = "9fc3995be0cb7ca55ab91f02c655a19b0287bbe5eb5548a0ad108234613a473c"
AUDIO_USB_VENDOR = "af2a3c936b57fa114df2d0dc3d72d0e1f5c62211a21c399a4e523cb4bfe08fe3"
ARM32_BASE_VENDOR = "776dcb5ba6610bb0b70bf0b8ae6b7a1dd2026e920975de03b8c06eed3694b6b6"
AUDIO_QUEUE_ODM = "2bb4ae870a51d907040672bbdadb26609d659f885e28d5f437151b01fcf50017"
ZYGOTE_OBSERVER_VENDOR = "806344c7132f62ec5320a9cee83e05168f95d8108bf4fadb6456c66c526f0b9f"
POST_DEXOPT_TRACE_VENDOR = "ad79d93e1ca2806cc8063d80ac1a0b2a8cb332ddfc2128ac25cb406872bdba06"
PERSISTENT_NODE_VENDOR = "563bad6294f62829359fd7540fbf78176ceb5f83eaedf09b9fa7fc688fd2b0c1"
QTI_PERF_SYSTEM = "7ea765f6dea1403b885085789df8eaff62096da43995e8667ff8bc72b8c464b7"
WELCOME_WATCHDOG_VENDOR = "a6b933179d3d3b73e165c5611be9776d6c23fda398a3d05832aaff787781463a"
WELCOME_COMPOSITOR_VENDOR = "f7984e1a98210b417af9c9f6215ca32b89d4074ca0aaf53bbc17ea639c72c8c9"
UNISKIA_SYSTEM = "8b5177e62cd1ba3f9df7750fec81559d69f6d45e6e193e40e00bf18d7eb6c773"


def guard(before, after, partition, image_bytes, full_boot_log=False, memfd=False,
          sf_trace=False, sf_signull=False, sf_gpu_wait=False, graphics_node=False,
          arm32_base=False, audio_queue=False, zygote_trace=False, qti_perf=False,
          watchdog_capture=False, sf_uniskia_wait=False, wifi_trace=False):
    mount_pattern = {"system": "system|system_root|system_ext|tmp/system",
                     "vendor": "vendor|tmp/vendor", "odm": "odm|vendor/odm|tmp/odm"}[partition]
    secondary_hash = DALVIK_SYSTEM if partition == "odm" else ODM
    vendor_check = f'    check_hash "$4" {DALVIK_VENDOR}' if partition != "vendor" else ""
    if wifi_trace:
        secondary_hash = AUDIO_QUEUE_ODM
        vendor_check = f'    check_hash "$4" {UNISKIA_SYSTEM}'
    elif sf_uniskia_wait:
        secondary_hash = AUDIO_QUEUE_ODM
        vendor_check = f'    check_hash "$4" {WELCOME_COMPOSITOR_VENDOR}'
    elif watchdog_capture:
        secondary_hash = AUDIO_QUEUE_ODM
        vendor_check = f'    check_hash "$4" {QTI_PERF_SYSTEM}'
    elif qti_perf:
        secondary_hash = AUDIO_QUEUE_ODM
        vendor_check = f'    check_hash "$4" {PERSISTENT_NODE_VENDOR}'
    elif zygote_trace:
        secondary_hash = AUDIO_QUEUE_ODM
        vendor_check = f'    check_hash "$4" {AUDIO_USB_SYSTEM}'
    elif audio_queue:
        secondary_hash = AUDIO_USB_SYSTEM
        vendor_check = f'    check_hash "$4" {ARM32_BASE_VENDOR}'
    elif arm32_base:
        secondary_hash = SF_SIGNULL_ODM
        vendor_check = f'    check_hash "$4" {AUDIO_USB_SYSTEM}'
    elif graphics_node:
        secondary_hash = SF_SIGNULL_ODM
        vendor_check = f'    check_hash "$4" {SF_GPU_SYSTEM}'
    elif sf_gpu_wait:
        secondary_hash = SF_SIGNULL_ODM
        vendor_check = f'    check_hash "$4" {SF_TRACE_VENDOR}'
    elif sf_signull:
        secondary_hash = MEMFD_SYSTEM
        vendor_check = f'    check_hash "$4" {SF_TRACE_VENDOR}'
    elif sf_trace:
        secondary_hash = APEX_ODM
        vendor_check = f'    check_hash "$4" {MEMFD_SYSTEM}'
    elif full_boot_log:
        secondary_hash = APEX_ODM
        vendor_check = f'    check_hash "$4" {DALVIK_SYSTEM}'
    elif memfd:
        secondary_hash = APEX_ODM
        vendor_check = f'    check_hash "$4" {FULL_LOG_VENDOR}'
    return f'''#!/sbin/sh
set -eu
check_hash() {{
    test -b "$1"
    set -- "$(sha256sum "$1")" "$2"
    test "${{1%% *}}" = "$2"
}}
case "$1" in
check)
    if grep -qE ' /({mount_pattern})(/| )' /proc/self/mountinfo; then exit 1; fi
    check_hash /dev/block/by-name/recovery {RECOVERY}
    check_hash /dev/block/by-name/vendor_boot {VENDOR_BOOT}
    check_hash "$3" {secondary_hash}
{vendor_check}
    test "$(blockdev --getsize64 "$2")" = {image_bytes}
    check_hash "$2" {before}
    ;;
verify)
    sync
    check_hash "$2" {after}
    ;;
*) exit 1 ;;
esac
'''.encode()


def build(archive, original, trace_dir, output, dalvik_cache=False, service_contexts=False,
          full_boot_log=False, memfd=False, sf_trace=False, sf_signull=False, sf_gpu_wait=False,
          mali_node=False, ion_node=False, arm32_base=False, audio_queue=False, zygote_trace=False,
          post_dexopt_trace=False, persistent_node=False, qti_perf=False, watchdog_capture=False,
          watchdog_resample=False, sf_uniskia_wait=False, wifi_trace=False):
    sparse = runpy.run_path(str(SIGNING / "build-monster-root-transfer.py"))
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    with ZipFile(archive) as source:
        updater = source.read(support["UPDATER"])
    if sha256(updater).hexdigest() != support["UPDATER_SHA"] or sha256(signing["cert_der"](cert)).hexdigest() != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the tested updater and the pinned owner certificate")
    odm_patch = service_contexts or sf_signull or audio_queue
    target_field = "image_sha256" if odm_patch else None
    companion = "system" if odm_patch else "odm"
    if wifi_trace:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        expected = WELCOME_COMPOSITOR_VENDOR
        if (receipt.get("wifi_trace") is not True or receipt.get("source_sha256") != expected
                or receipt.get("enforcing_policy_changed") is not False):
            raise ValueError("Expected the Wi-Fi logger on its exact Vendor baseline")
        label, marker = "wifi-startup", "WIFI_STARTUP"
        other_partition = ', map_partition("system")'
    elif sf_uniskia_wait:
        stage = runpy.run_path(str(SIGNING / "stage-sdk-full-system.py"))
        partition, image_bytes = "system", stage["IMAGE_BYTES"]
        receipt = json.loads((trace_dir / "system-receipt.json").read_bytes())
        expected = QTI_PERF_SYSTEM
        if (receipt.get("source_sha256") != expected or receipt.get("changed_executable") != stage["SF_PATH"]
                or receipt.get("surfaceflinger_uniskia_qualcomm_wait_bypassed") is not True):
            raise ValueError("Expected the measured UniSkia GPU wait correction")
        label, marker = "sf-uniskia-wait", "SF_UNISKIA_WAIT"
        other_partition = ', map_partition("vendor")'
    elif watchdog_capture or watchdog_resample:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        expected = WELCOME_WATCHDOG_VENDOR if watchdog_resample else PERSISTENT_NODE_VENDOR
        receipt_key = "watchdog_resample" if watchdog_resample else "watchdog_capture"
        if (receipt.get(receipt_key) is not True or receipt.get("source_sha256") != expected
                or receipt.get("enforcing_policy_changed") is not False):
            raise ValueError("Expected the Welcome watchdog diagnostic on its exact Vendor baseline")
        label, marker = ("welcome-compositor", "WELCOME_COMPOSITOR") if watchdog_resample else ("welcome-watchdog", "WELCOME_WATCHDOG")
        other_partition = ', map_partition("system")'
    elif qti_perf:
        stage = runpy.run_path(str(SIGNING / "stage-sdk-full-system.py"))
        partition, image_bytes = "system", stage["IMAGE_BYTES"]
        receipt = json.loads((trace_dir / "system-receipt.json").read_bytes())
        expected = AUDIO_USB_SYSTEM
        if (receipt.get("qti_perf") is not True or receipt.get("source_sha256") != expected
                or receipt.get("changed_jar") != "/system/framework/QPerformance.jar"):
            raise ValueError("Expected the staged Exynos feedback correction")
        label, marker = "qti-perf", "QTI_PERF"
        other_partition = ', map_partition("vendor")'
    elif zygote_trace or post_dexopt_trace or persistent_node:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        expected = POST_DEXOPT_TRACE_VENDOR if persistent_node else ZYGOTE_OBSERVER_VENDOR if post_dexopt_trace else ARM32_BASE_VENDOR
        receipt_key = "persistent_node_rule" if persistent_node else "post_dexopt_trace" if post_dexopt_trace else "zygote_trace"
        if (receipt.get(receipt_key) is not True or receipt.get("source_sha256") != expected
                or receipt.get("enforcing_policy_changed") is not False):
            raise ValueError("Expected the startup trace on its exact Vendor baseline")
        label, marker = (
            ("persistent-node", "PERSISTENT_NODE") if persistent_node else
            ("post-dexopt-trace", "POST_DEXOPT_TRACE") if post_dexopt_trace else
            ("zygote-trace", "ZYGOTE_TRACE")
        )
        other_partition = ', map_partition("system")'
    elif arm32_base:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "vendor-receipt.json").read_bytes())
        expected = AUDIO_USB_VENDOR
        if receipt.get("arm32_base") is not True or receipt.get("source_sha256") != expected:
            raise ValueError("Expected the staged ARM32 libbase for the exact audio baseline")
        label, marker = "arm32-base", "ARM32_BASE"
        other_partition = ', map_partition("system")'
    elif mali_node or ion_node:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        expected = MALI_NODE_VENDOR if ion_node else SF_TRACE_VENDOR
        receipt_key = "ion_node_rule" if ion_node else "mali_node_rule"
        if receipt.get(receipt_key) is not True or receipt.get("source_sha256") != expected:
            raise ValueError("Expected the original Samsung device-node correction")
        label, marker = ("ion-node", "ION_NODE") if ion_node else ("mali-node", "MALI_NODE")
        other_partition = ', map_partition("system")'
    elif full_boot_log or sf_trace:
        stage = runpy.run_path(str(Path(__file__).with_name("stage-rc9-tee-trace.py")))
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        expected = FULL_LOG_VENDOR if sf_trace else stage["APEX_VENDOR_SHA"]
        receipt_key = "surfaceflinger_backtrace" if sf_trace else "full_boot_log"
        if (receipt.get(receipt_key) is not True or receipt.get("source_sha256") != expected
                or receipt.get("enforcing_policy_changed") is not False):
            raise ValueError("Expected the boot diagnostic on its exact Vendor baseline")
        label, marker = ("surfaceflinger-trace", "SF_TRACE") if sf_trace else ("full-boot-log", "FULL_BOOT_LOG")
        other_partition = ', map_partition("system")'
    elif odm_patch:
        partition, image_bytes = "odm", 4_239_360
        receipt = json.loads((trace_dir / "odm-receipt.json").read_bytes())
        expected = SF_SIGNULL_ODM if audio_queue else APEX_ODM if sf_signull else ODM
        if receipt.get("source_odm_sha256") != expected or receipt.get("enforcing_gate_passed") is not True:
            raise ValueError("Expected the verified RC9 ODM policy receipt")
        label, marker = (("audio-queue", "AUDIO_QUEUE") if audio_queue else ("sf-signull", "SF_SIGNULL")
                         if sf_signull else ("service-contexts", "SERVICE_CONTEXTS"))
        other_partition = ', map_partition("vendor")'
    elif dalvik_cache or memfd or sf_gpu_wait:
        stage = runpy.run_path(str(SIGNING / "stage-sdk-full-system.py"))
        partition, image_bytes = "system", stage["IMAGE_BYTES"]
        receipt = json.loads((trace_dir / "system-receipt.json").read_bytes())
        if sf_gpu_wait:
            if (receipt.get("changed_executable") != stage["SF_PATH"]
                    or receipt.get("surfaceflinger_qualcomm_wait_bypassed") is not True):
                raise ValueError("Expected the staged SurfaceFlinger retry correction")
            expected = MEMFD_SYSTEM
            label, marker = "sf-gpu-wait", "SF_GPU_WAIT"
        elif receipt.get("changed_init_file") != stage["DALVIK_PATH"]:
            raise ValueError("Expected the staged init correction receipt")
        elif memfd:
            if receipt.get("shared_memory_backend") != "memfd":
                raise ValueError("Expected the staged memfd selection")
            expected = stage["MEMFD_SOURCE_HASH"]
            label, marker = "memfd", "MEMFD"
        else:
            expected = stage["DALVIK_SOURCE_HASH"]
            label, marker = "DALVIK-cache", "DALVIK_FIX"
        other_partition = ', map_partition("vendor")'
    else:
        partition, image_bytes = "vendor", BYTES
        receipt = json.loads((trace_dir / "trace-receipt.json").read_bytes())
        cache = receipt.get("cache_backed") is True
        log = receipt.get("daemon_log") is True
        nodes = receipt.get("tee_nodes") is True
        kind = "node-fix" if nodes else "daemon-log" if log else "cache-trace" if cache else "trace"
        expected = TEE_NODES_BASE if nodes else DAEMON_LOG_BASE if log else CACHE_BASE if cache else BASE
        label, marker = f"TEE-{kind}", "TEE_TRACE"
        other_partition = ""
    names = [f"SM-G998B-RC9-{label}-{action}-owner-signed.zip" for action in ("install", "rollback")]
    if any((output / part).exists() for name in names for part in (name, name + ".receipt.json")):
        raise FileExistsError("Use unused trace ZIP and receipt names")
    with tempfile.TemporaryDirectory(prefix="rc9-trace-zip-", dir=output) as folder:
        scratch = Path(folder)
        ranges, positions, hashes = sparse["compare"](original, trace_dir / f"{partition}.img", scratch, image_bytes=image_bytes)
        if hashes != (expected, receipt[target_field or f"{partition}_sha256"]):
            raise ValueError("Source or candidate partition does not match its exact image receipt")
        for index, name in enumerate(names):
            before, after = hashes[index], hashes[1 - index]
            helper = guard(before, after, partition, image_bytes, full_boot_log, memfd, sf_trace,
                           sf_signull, sf_gpu_wait, mali_node or ion_node, arm32_base, audio_queue,
                           zygote_trace or post_dexopt_trace or persistent_node, qti_perf,
                           watchdog_capture or watchdog_resample, sf_uniskia_wait, wifi_trace)
            subprocess.run(["sh", "-n"], input=helper, check=True)
            transfer, payload, blocks = sparse["compressed_transfer"](ranges, positions[1 - index], scratch)
            action = ("INSTALL", "ROLLBACK")[index]
            edify = f'''getprop("ro.product.device") == "p3s" || abort("Unexpected device");
getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected model");
getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected bootloader");
getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2" || abort("Unexpected recovery");
assert(package_extract_file("{HELPER}", "/tmp/{HELPER}"));
run_program("/sbin/sh", "/tmp/{HELPER}", "check", map_partition("{partition}"), map_partition("{companion}"){other_partition}) == "0" || abort("RC9 baseline mismatch or {partition} mounted");
assert(block_image_update(map_partition("{partition}"), package_extract_file("{partition}.transfer.list"), "{partition}.new.dat.br", "{partition}.patch.dat"));
run_program("/sbin/sh", "/tmp/{HELPER}", "verify", map_partition("{partition}")) == "0" || abort("RC9 {partition} readback failed");
ui_print("P3S_RC9_{marker}_{action}_VERIFIED");
'''
            staged = scratch / name
            with ZipFile(staged, "x", compression=ZIP_STORED) as package:
                for entry, contents in {support["UPDATER"]: updater, support["EDIFY"]: edify.encode(),
                                        support["CERTIFICATE"]: cert.read_bytes(), HELPER: helper,
                                        f"{partition}.transfer.list": transfer.encode(), f"{partition}.patch.dat": b""}.items():
                    package.writestr(entry, contents)
                package.write(payload, f"{partition}.new.dat.br")
            signed = signing["sign_zip"](staged, key, cert)
            archive_hash = support["verify_cms"](staged, cert, signed, scratch)
            with ZipFile(staged) as package:
                if package.testzip():
                    raise ValueError("The signed trace ZIP did not pass CRC verification")
            record = {"archive_sha256": archive_hash, "bytes": staged.stat().st_size, "only_write": partition,
                      f"source_{partition}_sha256": before, f"target_{partition}_sha256": after, "blocks": blocks,
                      "changed_ranges": ranges, "owner_cms_verified": True, "handset_execution_verified": False}
            (scratch / (name + ".receipt.json")).write_text(json.dumps(record, indent=2) + "\n")
            print(name, blocks, archive_hash)
        for name in names:
            for part in (name + ".receipt.json", name):
                (scratch / part).rename(output / part)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "original", "trace-dir", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dalvik-cache", action="store_true")
    modes.add_argument("--service-contexts", action="store_true")
    modes.add_argument("--full-boot-log", action="store_true")
    modes.add_argument("--memfd", action="store_true")
    modes.add_argument("--sf-trace", action="store_true")
    modes.add_argument("--sf-signull", action="store_true")
    modes.add_argument("--sf-gpu-wait", action="store_true")
    modes.add_argument("--mali-node", action="store_true")
    modes.add_argument("--ion-node", action="store_true")
    modes.add_argument("--arm32-base", action="store_true")
    modes.add_argument("--audio-queue", action="store_true")
    modes.add_argument("--zygote-trace", action="store_true")
    modes.add_argument("--post-dexopt-trace", action="store_true")
    modes.add_argument("--persistent-node", action="store_true")
    modes.add_argument("--qti-perf", action="store_true")
    modes.add_argument("--watchdog-capture", action="store_true")
    modes.add_argument("--watchdog-resample", action="store_true")
    modes.add_argument("--sf-uniskia-wait", action="store_true")
    modes.add_argument("--wifi-trace", action="store_true")
    build(**vars(parser.parse_args()))
