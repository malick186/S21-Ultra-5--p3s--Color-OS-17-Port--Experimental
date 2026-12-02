#!/usr/bin/env python3
"""Build a host-only Vendor image that traces the existing RC9 TrustZone gates."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


PROJECT = Path(__file__).resolve().parent.parent
VENDOR_SHA = "79ffdb2ad3220a855182c350a368d12ea54c0b6c4276db634b0faec89bd37b5a"
TRACED_VENDOR_SHA = "519bc7a87e161964ac1daaf761264fb8f234c8f66aa0cbfd7bbefb27f5e62446"
CACHE_VENDOR_SHA = "54c257d45b9e3b102eab56c99f52019159b409de66df3c9f8610d8edac08af46"
DAEMON_LOG_VENDOR_SHA = "3fc60db4db02f938d3a3e9600fc3200de2603958754e1965d9f91d49ffbc8259"
APEX_VENDOR_SHA = "15bdb6b872a601f20c747683361aa58ab07ad0831686a82009f16c3940b50463"
FULL_LOG_KIB = 2048
FULL_LOG_ROTATIONS = 3
FULL_LOG_VENDOR_SHA = "97156e19b1a6feb5fb4608daabc065af0b68ea9adc40d88384d0d5fe0490d95a"
SF_CAPTURE = "/bin/p3s-capture-surfaceflinger"
SF_TRACE_VENDOR_SHA = "bbfa1cb579e5ba0ec67ac8572c1afa3a28c03bf104b9a195d328ee5d4b6dfc5e"
MALI_VENDOR_SHA = "539cfce4d97396ac8f538cd65261a39967c7c5a292e843a71df54bbf3185cf75"
VENDOR_CONTEXTS = "/etc/selinux/vendor_file_contexts"
ION_VENDOR_SHA = "15afd28b1d776df6f2fd7847c6f3c131c7c3fceb03dc6f6841f30ba24e4a085f"
ARM32_CPP_SHA = "238a0bacd6ad699a88988a36881817452690d238bea31d4ac31f257a1afbc1a2"
ARM32_DIRECTORY = "/p3s-arm32"
ARM32_CPP = ARM32_DIRECTORY + "/libc++.so"
ARM32_AUDIO_VENDOR_SHA = "af2a3c936b57fa114df2d0dc3d72d0e1f5c62211a21c399a4e523cb4bfe08fe3"
ARM32_BASE_SHA = "f369320421eb97b1f40afee6bd3f45c706c0f2a07858e9ce660b717b24c124f5"
ARM32_BASE = ARM32_DIRECTORY + "/libbase.so"
ZYGOTE_TRACE_VENDOR_SHA = "776dcb5ba6610bb0b70bf0b8ae6b7a1dd2026e920975de03b8c06eed3694b6b6"
POST_DEXOPT_VENDOR_SHA = "806344c7132f62ec5320a9cee83e05168f95d8108bf4fadb6456c66c526f0b9f"
PERSISTENT_NODE_VENDOR_SHA = "ad79d93e1ca2806cc8063d80ac1a0b2a8cb332ddfc2128ac25cb406872bdba06"
PERSISTENT_NODE = b"/dev/block/platform/13100000.ufs/by-name/persistent"
WATCHDOG_VENDOR_SHA = "563bad6294f62829359fd7540fbf78176ceb5f83eaedf09b9fa7fc688fd2b0c1"
WATCHDOG_RESAMPLE_VENDOR_SHA = "a6b933179d3d3b73e165c5611be9776d6c23fda398a3d05832aaff787781463a"
WATCHDOG_CAPTURE = "/bin/p3s-capture-welcome-watchdog"
WIFI_TRACE_VENDOR_SHA = "f7984e1a98210b417af9c9f6215ca32b89d4074ca0aaf53bbc17ea639c72c8c9"
TARGET = "/etc/init/teegris_v4.rc"
UEVENT_TARGET = "/etc/ueventd.rc"
TEE_NODES = {b"/dev/tzdev", b"/dev/tzirs", b"/dev/tziwsock", b"/dev/tziwshmem"}
CACHE_SETUP = b"""    mkdir /mnt/vendor/p3s_rc9_cache 0700 root root
    mkdir /mnt/vendor/p3s_rc9_trace 0700 root root
    mount ext4 /dev/block/by-name/cache /mnt/vendor/p3s_rc9_cache rw nosuid nodev noexec noatime errors=remount-ro
    mount none /mnt/vendor/p3s_rc9_cache/p3s_rc9_trace /mnt/vendor/p3s_rc9_trace bind
    umount /mnt/vendor/p3s_rc9_cache
    write /mnt/vendor/p3s_rc9_trace/CACHE_BOUND P3S_RC9_TRACE_CACHE_BOUND
"""


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def marker(name):
    tag = f"P3S_RC9_TRACE_{name}"
    return f'    write /dev/kmsg "<5>{tag}"\n    write /dev/pmsg0 "{tag}"\n'.encode()


def instrument(data):
    points = {
        b"    start tz_service\n": ("TZ_START", "TZ_WAIT"),
        b"    wait_for_prop vendor.tzdaemon Ready\n": (None, "TZ_READY"),
        b"    start tzts_service\n": ("TZTS_START", "TZTS_WAIT"),
        b"    wait_for_prop vendor.tzts_daemon Ready\n": (None, "TZTS_READY"),
        b"on post-fs-data\n": (None, "POST_FS_DATA"),
    }
    for line, (before, after) in points.items():
        if data.count(line) != 1:
            raise ValueError(f"Expected exactly one existing init action for {line!r}")
        data = data.replace(line, (marker(before) if before else b"") + line + marker(after), 1)
    return data + b"\non boot\n" + marker("BOOT")


def cache_trace(data):
    marker_line = rb'^    write /dev/pmsg0 "P3S_RC9_TRACE_([A-Z_]+)"$'
    found = re.findall(marker_line, data, re.M)
    expected = {b"TZ_START", b"TZ_WAIT", b"TZ_READY", b"TZTS_START", b"TZTS_WAIT", b"TZTS_READY", b"POST_FS_DATA", b"BOOT"}
    if len(found) != len(expected) or set(found) != expected or data.count(b"on post-fs\n") != 1:
        raise ValueError("Expected the exact previous RC9 trace hooks")
    return re.sub(marker_line, lambda m: m[0] + b"\n    write /mnt/vendor/p3s_rc9_trace/" + m[1]
                  + b" P3S_RC9_TRACE_" + m[1], data, flags=re.M).replace(b"on post-fs\n", b"on post-fs\n" + CACHE_SETUP, 1)


def daemon_log(data):
    hook = b"    umount /mnt/vendor/p3s_rc9_cache\n"
    if data.count(hook) != 1 or b"service p3s_rc9_tee_log" in data:
        raise ValueError("Expected the exact cache trace mount setup")
    setup = b"""    mkdir /mnt/p3s_rc9_tzlogs 0755 root root
    mount none /mnt/vendor/p3s_rc9_cache/p3s_rc9_trace/logs /mnt/p3s_rc9_tzlogs bind
""" + hook + b"    start p3s_rc9_tee_log\n"
    service = b"""
service p3s_rc9_tee_log /system/bin/sh -c "printf 'P3S_RC9_TEE_LOG_STARTED\\n' >> /mnt/p3s_rc9_tzlogs/daemon.log; exec /system/bin/logcat -b all -v threadtime -m 400 -e '[Tt][Zz]daemon|[Tt][Zz]_service|[Tt][Zz][Dd]ev|[Tt][Ee][Ee][Gg][Rr][Ii][Ss]|[Ff]ailed|[Dd]enied' >> /mnt/p3s_rc9_tzlogs/daemon.log 2>&1"
    user shell
    group shell log
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    return data.replace(hook, setup, 1) + service


def tee_nodes(data):
    if sha256(data).hexdigest() != "fca666ef588057011b0c20bea0a00c285790ad5ea8fdf1e946914ceb8d343446":
        raise ValueError("Unexpected Samsung ueventd source")
    lines = [line for line in data.splitlines() if line.split() and line.split()[0] in TEE_NODES]
    if len(lines) != len(TEE_NODES) or {line.split()[0] for line in lines} != TEE_NODES:
        raise ValueError("Expected one rule per Samsung TrustZone node")
    return b"# Samsung TrustZone nodes from the original p3s ueventd rules.\n" + b"\n".join(lines) + b"\n"


def full_boot_trace(data):
    prefix = b"service p3s_rc9_tee_log "
    old, = [line for line in data.splitlines() if line.startswith(prefix)]
    if b"logcat -b all -v threadtime -m 400 -e " not in old or b"on property:sys.boot_completed=1" in data:
        raise ValueError("Expected the original bounded TrustZone logger")
    path = "/mnt/p3s_rc9_tzlogs/full-boot.log"
    command = (
        f"""/system/bin/sh -c "printf 'P3S_RC9_FULL_BOOT_LOG_STARTED\\n' >> {path}; """
        f"""exec /system/bin/logcat -b all -v threadtime -f {path} -r {FULL_LOG_KIB} -n {FULL_LOG_ROTATIONS} '*:V'" """
    ).strip().encode()
    stop = b"\non property:sys.boot_completed=1\n    stop p3s_rc9_tee_log\n"
    return data.replace(old, prefix + command, 1) + stop


def zygote_trace(data):
    hook = b"    start p3s_rc9_tee_log\n"
    if data.count(hook) != 1 or b"p3s_zygote_observer" in data:
        raise ValueError("Expected the installed cache-backed boot logger")
    properties = (
        "odsign.key.done odsign.verification.done bpf.progs_loaded apexd.status "
        "init.svc.odsign init.svc.bpfloader init.svc.netd1shot init.svc.netd "
        "init.svc.zygote init.svc.zygote_secondary init.svc.statsd "
        "init.svc.adbd sys.usb.config sys.boot_completed"
    )
    command = (
        "{ i=0; while [ $i -lt 60 ]; do echo sample=$i; "
        f"for p in {properties}; do printf '%s=' $p; /system/bin/getprop $p; done; "
        "case $(/system/bin/getprop sys.boot_completed) in 1) break;; esac; "
        "i=$((i+1)); /system/bin/sleep 2; done; } > /mnt/p3s_rc9_tzlogs/zygote-state.txt 2>&1"
    )
    command = command.replace("$", "$$")
    service = f'''
service p3s_zygote_observer /system/bin/sh -c "{command}"
    user shell
    group shell log
    seclabel u:r:shell:s0
    disabled
    oneshot
'''.encode()
    return data.replace(hook, hook + b"    start p3s_zygote_observer\n", 1) + service


def post_dexopt_trace(data):
    prefix = b"service p3s_rc9_tee_log "
    original, = [line for line in data.splitlines() if line.startswith(prefix)]
    if b"full-boot.log -r 2048 -n 3 '*:V'" not in original:
        raise ValueError("Expected the exact current boot logger")
    path = "/mnt/p3s_rc9_tzlogs/post-dexopt.log"
    tags = (
        "AndroidRuntime:V DEBUG:V Watchdog:V SystemServer:V SystemServerTiming:D "
        "ActivityManager:I ActivityTaskManager:I BootMonitor:V BootReceiver:I "
        "PackageManager:I ArtService:I artd:W installd:W vold:W zygote:W "
        "boot_progress_start:I boot_progress_system_run:I boot_progress_pms_ready:I "
        "boot_progress_ams_ready:I boot_progress_enable_screen:I "
        "am_crash:I am_anr:I am_proc_died:I bootanim:I init:W"
    )
    command = (
        f"/system/bin/logcat -b main -b system -b events -b crash -v threadtime "
        f"-f {path} -r 1024 -n 3 {tags} '*:S' & "
        f"while kill -0 $$! 2>/dev/null; do /system/bin/sleep 2; /system/bin/sync -d {path}; done"
    )
    return data.replace(original, prefix + f'/system/bin/sh -c "{command}"'.encode(), 1)


def sf_stack_trace(data):
    if b"P3S_RC9_FULL_BOOT_LOG_STARTED" not in data or b"p3s_capture_surfaceflinger" in data:
        raise ValueError("Expected the existing extended logger")
    return data + b"""
on property:init.svc.surfaceflinger=running
    start p3s_capture_surfaceflinger

service p3s_capture_surfaceflinger /vendor/bin/p3s-capture-surfaceflinger
    user root
    group root shell log
    seclabel u:r:dumpstate:s0
    disabled
    oneshot
"""


def welcome_watchdog_trace(data):
    hook = b"    start p3s_rc9_tee_log\n"
    if data.count(hook) != 1 or b"p3s_capture_welcome_watchdog" in data:
        raise ValueError("Expected the current cache-backed startup logger")
    return data.replace(hook, hook + b"    start p3s_capture_welcome_watchdog\n", 1) + b"""
service p3s_capture_welcome_watchdog /vendor/bin/p3s-capture-welcome-watchdog
    user root
    group root shell log
    seclabel u:r:dumpstate:s0
    disabled
    oneshot
"""


def wifi_startup_trace(data):
    hook = b"    start p3s_rc9_tee_log\n"
    if data.count(hook) != 1 or b"p3s_capture_wifi" in data:
        raise ValueError("Expected the current cache-backed startup logger")
    path = "/mnt/p3s_rc9_tzlogs/wifi-startup.log"
    tags = (
        "WifiService:V WifiServiceImpl:V WifiNative:V WifiVendorHal:V WifiHal:V "
        "WifiHalAidlImpl:V WifiHalHidlImpl:V HalDeviceManager:V "
        "WifiClientModeManager:V ClientModeManager:V ClientModeImpl:V ActiveModeWarden:V "
        "WifiScanningService:V WifiConnectivityManager:V WifiNl80211Manager:V "
        "SupplicantStaIfaceHal:V SupplicantStaIfaceHalHidlImpl:V SupplicantStaIfaceHalAidlImpl:V "
        "OSupplicantStaIfaceHal:V OSupplicantStaIfaceHalHidlImpl:V "
        "OplusSupplicantStaIfaceHal:V OplusSupplicantStaIfaceHalHidlImpl:V OplusWifiHalService:V "
        "wpa_supplicant:V wificond:V Nl80211Native:V WifiHAL:V WifiVendor:V "
        "android.hardware.wifi@1.0-service:V hwservicemanager:I HidlServiceManagement:I "
        "init:W ConnectivityService:I apexd:W"
    )
    command = (
        f"/system/bin/logcat -b all -v threadtime -f {path} -r 1024 -n 3 {tags} '*:S' & "
        "child=$$!; i=0; while [ $$i -lt 500 ] && kill -0 $$child 2>/dev/null; do "
        f"/system/bin/sleep 2; /system/bin/sync -d {path}; i=$$((i+1)); done; "
        "kill $$child 2>/dev/null"
    )
    service = f'''
service p3s_capture_wifi /system/bin/sh -c "{command}"
    user shell
    group shell log
    seclabel u:r:shell:s0
    disabled
    oneshot
'''.encode()
    return data.replace(hook, hook + b"    start p3s_capture_wifi\n", 1) + service


def stage(source, output, cache=False, log=False, nodes=False, apex_lookup=False,
          full_log=False, sf_capture=None, mali_node=False, ion_node=False, audio_lib=None, arm32_base=None,
          trace_zygote=False, trace_post_dexopt=False, persistent_node=False, watchdog_capture=None,
          watchdog_resample=None, wifi_trace=False):
    helper = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
    ext4 = helper["EXT4"]
    run = helper["run"]
    expected = DAEMON_LOG_VENDOR_SHA if nodes else CACHE_VENDOR_SHA if log else TRACED_VENDOR_SHA if cache else VENDOR_SHA
    target = UEVENT_TARGET if nodes else TARGET
    if apex_lookup:
        expected = "f7d37a2cc86f7e36b74589c435977a80e9fd98408f7fc5ad18cf77bb1d33073a"
        target = "/etc/selinux/plat_pub_versioned.cil"
    elif full_log:
        expected = APEX_VENDOR_SHA
    elif sf_capture:
        expected = FULL_LOG_VENDOR_SHA
    elif mali_node:
        expected, target = SF_TRACE_VENDOR_SHA, UEVENT_TARGET
    elif ion_node:
        expected, target = MALI_VENDOR_SHA, UEVENT_TARGET
    elif audio_lib:
        expected = ION_VENDOR_SHA
    elif arm32_base:
        expected = ARM32_AUDIO_VENDOR_SHA
    elif trace_zygote:
        expected = ZYGOTE_TRACE_VENDOR_SHA
    elif trace_post_dexopt:
        expected = POST_DEXOPT_VENDOR_SHA
    elif persistent_node:
        expected, target = PERSISTENT_NODE_VENDOR_SHA, UEVENT_TARGET
    elif watchdog_capture:
        expected = WATCHDOG_VENDOR_SHA
    elif watchdog_resample:
        expected = WATCHDOG_RESAMPLE_VENDOR_SHA
    elif wifi_trace:
        expected = WIFI_TRACE_VENDOR_SHA
    capture_source = sf_capture or watchdog_capture or watchdog_resample
    capture_path = WATCHDOG_CAPTURE if watchdog_capture or watchdog_resample else SF_CAPTURE
    template = "/ueventd.rc" if nodes else target
    leaf = Path(target).name
    if digest(source) != expected:
        raise ValueError("Expected the exact installed RC9 Vendor source")
    partition_only = apex_lookup or audio_lib or arm32_base
    receipt_name = "vendor-receipt.json" if partition_only else "trace-receipt.json"
    artifacts = ("vendor.img", receipt_name) if partition_only else ("vendor.img", leaf, receipt_name)
    if not output.is_dir() or any((output / name).exists() for name in artifacts):
        raise ValueError("Use an existing scratch directory with no trace outputs")
    blocks, block_size, uuid = helper["filesystem_geometry"](source)
    size = blocks * block_size
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    with tempfile.TemporaryDirectory(prefix="rc9-tee-trace-", dir=output) as directory:
        scratch = Path(directory)
        image = scratch / "vendor.img"
        shutil.copyfile(source, image)
        with image.open("r+b") as image_file:
            image_file.seek(size)
            tail = image_file.read()
            image_file.truncate(size)
        run("e2fsck", "-fn", image)
        avb, builder, salt = helper["tail_descriptor"](avbtool, image, tail, "vendor")
        if nodes and b"File not found" not in run("debugfs", "-R", f"stat {target}", source).stderr:
            raise ValueError("The imported ueventd path already exists")
        original = run("debugfs", "-R", f"cat {template}", source).stdout
        trace = scratch / leaf
        transform = (wifi_startup_trace if wifi_trace else welcome_watchdog_trace if watchdog_capture else
                     post_dexopt_trace if trace_post_dexopt else zygote_trace if trace_zygote
                     else sf_stack_trace if sf_capture else full_boot_trace if full_log else tee_nodes if nodes
                     else daemon_log if log else cache_trace if cache else instrument)
        if apex_lookup:
            policy = runpy.run_path(str(PROJECT / "release-signing/stage-rc9-teegris.py"))
            baseline = PROJECT / "rc6-policy/v5-ownership-classified/plat_pub_versioned.cil"
            if original != baseline.read_bytes():
                raise ValueError("Vendor does not contain the measured strict compiler input")
            changed = policy["apex_legacy_fix"](original)
            if changed != (output / leaf).read_bytes():
                raise ValueError("Vendor correction differs from the staged compiler input")
        elif mali_node or ion_node or persistent_node:
            device = PERSISTENT_NODE if persistent_node else b"/dev/ion" if ion_node else b"/dev/mali0"
            mode = b"0660" if persistent_node else b"0666"
            stock_rules = run("debugfs", "-R", "cat /ueventd.rc", source).stdout
            row, = [line for line in stock_rules.splitlines() if line.split()[:1] == [device]]
            if row.split() != [device, mode, b"system", b"system"] or any(
                    line.split()[:1] == [device] for line in original.splitlines()):
                raise ValueError("Expected a Samsung node rule missing from the active ueventd file")
            changed = original + row + b"\n"
        elif audio_lib or arm32_base or watchdog_resample:
            changed = original
        else:
            changed = transform(original)
        trace.write_bytes(changed)
        metadata = ext4["stat_metadata"](source, template)
        attrs = {name: scratch / name for name in metadata["xattr_sizes"]}
        for name, path in attrs.items():
            ext4["read_xattr"](source, template, name, path, metadata["xattr_sizes"][name])
        if nodes:
            label = b"u:object_r:vendor_configs_file:s0\0"
            attrs["security.selinux"].write_bytes(label)
            metadata["xattr_sizes"]["security.selinux"] = str(len(label))
        parent = str(Path(target).parent)
        directory_info = ext4["debugfs"](source, f"stat {parent}")
        commands = ext4["edit_commands"](target, trace, metadata, attrs, not nodes)
        times = re.findall(r"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", directory_info)
        if len(times) != 4:
            raise ValueError("Unexpected init directory timestamps")
        commands += [f"set_inode_field {parent} {field} {value}" for field, value in times]
        if audio_lib:
            if digest(audio_lib) != ARM32_CPP_SHA or b"File not found" not in run(
                    "debugfs", "-R", f"stat {ARM32_DIRECTORY}", source).stderr:
                raise ValueError("Expected the exact compatible MonsterROM ARM32 C++ library and an unused overlay path")
            library = scratch / "libc++.so"
            shutil.copyfile(audio_lib, library)
            label = scratch / "arm32.label"
            label.write_bytes(b"u:object_r:system_lib_file:s0\0")
            commands = [
                f"mkdir {ARM32_DIRECTORY}",
                f"write {library} {ARM32_CPP}",
                f"set_inode_field {ARM32_CPP} mode 0100644",
                f"ea_set -f {label} {ARM32_DIRECTORY} security.selinux",
                f"ea_set -f {label} {ARM32_CPP} security.selinux",
            ]
        elif arm32_base:
            if (digest(arm32_base) != ARM32_BASE_SHA or b"File not found" not in run(
                    "debugfs", "-R", f"stat {ARM32_BASE}", source).stderr):
                raise ValueError("Expected the exact MonsterROM ARM32 libbase and an unused overlay path")
            library = scratch / "libbase.so"
            shutil.copyfile(arm32_base, library)
            label = scratch / "arm32.label"
            label.write_bytes(b"u:object_r:system_lib_file:s0\0")
            commands = [f"write {library} {ARM32_BASE}", f"set_inode_field {ARM32_BASE} mode 0100644",
                        f"ea_set -f {label} {ARM32_BASE} security.selinux"]
        if ion_node:
            context_source = run("debugfs", "-R", f"cat {VENDOR_CONTEXTS}", source).stdout
            if any(line.split()[:1] == [b"/dev/ion"] for line in context_source.splitlines()):
                raise ValueError("The active Vendor already labels the ION device")
            context_file = scratch / "vendor_file_contexts"
            context_file.write_bytes(context_source.rstrip(b"\n") + b"\n/dev/ion    u:object_r:ion_device:s0\n")
            context_metadata = ext4["stat_metadata"](source, VENDOR_CONTEXTS)
            context_attrs = {name: scratch / f"contexts.{name}" for name in context_metadata["xattr_sizes"]}
            for name, path in context_attrs.items():
                ext4["read_xattr"](source, VENDOR_CONTEXTS, name, path, context_metadata["xattr_sizes"][name])
            commands += ext4["edit_commands"](VENDOR_CONTEXTS, context_file, context_metadata, context_attrs, True)
            context_parent = str(Path(VENDOR_CONTEXTS).parent)
            context_dir = ext4["debugfs"](source, f"stat {context_parent}")
            context_times = re.findall(r"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s", context_dir)
            if len(context_times) != 4:
                raise ValueError("Unexpected SELinux directory timestamps")
            commands += [f"set_inode_field {context_parent} {field} {value}" for field, value in context_times]
        if capture_source:
            payload = scratch / Path(capture_path).name
            shutil.copyfile(capture_source, payload)
            elf = run("readelf", "-h", "-l", payload).stdout
            missing = b"File not found" in run("debugfs", "-R", f"stat {capture_path}", source).stderr
            if b"AArch64" not in elf or b"INTERP" in elf or missing == bool(watchdog_resample):
                raise ValueError("Unexpected diagnostic ELF or Vendor path baseline")
            label = scratch / "capture.label"
            label.write_bytes(b"u:object_r:dumpstate_exec:s0\0")
            if watchdog_resample:
                commands.append(f"rm {capture_path}")
            commands += [f"write {payload} {capture_path}", f"set_inode_field {capture_path} mode 0100755",
                         f"set_inode_field {capture_path} uid 0", f"set_inode_field {capture_path} gid 0",
                         f"ea_set -f {label} {capture_path} security.selinux"]
        edits = scratch / "debugfs.edits"
        edits.write_text("\n".join(commands) + "\n")
        run("debugfs", "-w", "-f", edits, image)
        if (run("debugfs", "-R", f"cat {target}", image).stdout != trace.read_bytes()
                or ext4["stat_metadata"](image, target) != metadata
                or ext4["debugfs"](image, f"stat {parent}") != directory_info
                or helper["filesystem_geometry"](image) != (blocks, block_size, uuid)):
            raise ValueError("Instrumented file or metadata failed readback")
        for name, path in attrs.items():
            readback = scratch / (name + ".verified")
            ext4["read_xattr"](image, target, name, readback, metadata["xattr_sizes"][name])
            if readback.read_bytes() != path.read_bytes():
                raise ValueError(f"Unexpected edit to {name}")
        if ion_node:
            if (run("debugfs", "-R", f"cat {VENDOR_CONTEXTS}", image).stdout != context_file.read_bytes()
                    or ext4["stat_metadata"](image, VENDOR_CONTEXTS) != context_metadata
                    or ext4["debugfs"](image, f"stat {context_parent}") != context_dir):
                raise ValueError("ION file-context content or metadata failed readback")
            for name, path in context_attrs.items():
                readback = scratch / f"contexts.{name}.verified"
                ext4["read_xattr"](image, VENDOR_CONTEXTS, name, readback, context_metadata["xattr_sizes"][name])
                if readback.read_bytes() != path.read_bytes():
                    raise ValueError(f"Unexpected file-context xattr change to {name}")
        if capture_source:
            readback = scratch / "capture.label.verified"
            ext4["read_xattr"](image, capture_path, "security.selinux", readback, len(label.read_bytes()))
            if (readback.read_bytes() != label.read_bytes()
                    or run("debugfs", "-R", f"cat {capture_path}", image).stdout != payload.read_bytes()):
                raise ValueError("Diagnostic executable failed readback")
        if audio_lib:
            for entry in (ARM32_DIRECTORY, ARM32_CPP):
                readback = scratch / "arm32-verified.label"
                ext4["read_xattr"](image, entry, "security.selinux", readback, len(label.read_bytes()))
                if readback.read_bytes() != label.read_bytes():
                    raise ValueError(f"Unexpected ARM32 overlay label on {entry}")
                readback.unlink()
            if sha256(run("debugfs", "-R", f"cat {ARM32_CPP}", image).stdout).hexdigest() != ARM32_CPP_SHA:
                raise ValueError("The staged ARM32 C++ library failed exact readback")
        if arm32_base:
            readback = scratch / "arm32-verified.label"
            ext4["read_xattr"](image, ARM32_BASE, "security.selinux", readback, len(label.read_bytes()))
            installed = run("debugfs", "-R", f"cat {ARM32_BASE}", image).stdout
            if readback.read_bytes() != label.read_bytes() or sha256(installed).hexdigest() != ARM32_BASE_SHA:
                raise ValueError("The staged ARM32 libbase failed exact readback")
        run("e2fsck", "-fn", image)
        _, measured_size, updated_tail = helper["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "vendor", salt)
        if measured_size != size or len(updated_tail) != len(tail):
            raise ValueError("Unexpected Vendor integrity geometry")
        with image.open("ab") as stream:
            stream.write(updated_tail)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        scope = "Host-only RC9 APEX policy Vendor change" if apex_lookup else "Host-only RC9 TrustZone Vendor change"
        if full_log:
            scope = "Host-only RC9 extended boot trace"
        result = {"scope": scope, "source_sha256": expected,
                  "vendor_sha256": digest(image), "bytes": image.stat().st_size, "changed_file": target,
                  "trace_sha256": sha256(trace.read_bytes()).hexdigest(), "enforcing_policy_changed": apex_lookup,
                  "trustzone_gates_changed": False, "handset_write_attempted": False, "cache_backed": cache or log,
                  "daemon_log": log, "tee_nodes": nodes}
        if full_log:
            result.update(full_boot_log=True, cache_backed=True, rotation_kib=FULL_LOG_KIB,
                          rotated_files=FULL_LOG_ROTATIONS, stops_at_boot_completed=True)
        if sf_capture:
            result.update(surfaceflinger_backtrace=True, cache_backed=True, capture_path=SF_CAPTURE,
                          capture_sha256=digest(payload))
        if mali_node:
            result.update(scope="RC9 Samsung Mali device rule", mali_node_rule=True)
        if ion_node:
            result.update(scope="RC9 Samsung ION device rules", ion_node_rule=True, changed_contexts=VENDOR_CONTEXTS)
        if audio_lib:
            result.update(scope="RC9 ARM32 C++ library for the Samsung audio service",
                          changed_file=ARM32_CPP, audio_usb=True, library_sha256=ARM32_CPP_SHA)
        if arm32_base:
            result.update(scope="RC9 ARM32 libbase for Samsung media services",
                          changed_file=ARM32_BASE, arm32_base=True, library_sha256=ARM32_BASE_SHA)
        if trace_zygote:
            result.update(scope="RC9 Zygote startup observer", zygote_trace=True, cache_backed=True)
        if trace_post_dexopt:
            result.update(scope="RC9 post-dexopt startup trace", post_dexopt_trace=True, cache_backed=True)
        if persistent_node:
            result.update(scope="RC9 original Samsung persistent block node ownership",
                          persistent_node_rule=True)
        if watchdog_capture:
            result.update(scope="RC9 Welcome watchdog capture", watchdog_capture=True, cache_backed=True,
                          capture_path=capture_path, capture_sha256=digest(payload))
        if watchdog_resample:
            result.update(scope="RC9 compositor backtrace at Welcome watchdog", watchdog_resample=True,
                          cache_backed=True, capture_path=capture_path, capture_sha256=digest(payload))
        if wifi_trace:
            result.update(scope="RC9 Wi-Fi startup trace", wifi_trace=True, cache_backed=True)
        (scratch / receipt_name).write_text(json.dumps(result, indent=2) + "\n")
        for name in artifacts:
            (scratch / name).rename(output / name)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cache", action="store_true")
    mode.add_argument("--daemon-log", action="store_true")
    mode.add_argument("--tee-nodes", action="store_true")
    mode.add_argument("--apex-lookup", action="store_true")
    mode.add_argument("--full-boot-log", action="store_true")
    mode.add_argument("--surfaceflinger-backtrace", type=Path)
    mode.add_argument("--mali-node", action="store_true")
    mode.add_argument("--ion-node", action="store_true")
    mode.add_argument("--audio-library", type=Path)
    mode.add_argument("--arm32-base-library", type=Path)
    mode.add_argument("--zygote-trace", action="store_true")
    mode.add_argument("--post-dexopt-trace", action="store_true")
    mode.add_argument("--persistent-node", action="store_true")
    mode.add_argument("--watchdog-capture", type=Path)
    mode.add_argument("--watchdog-resample", type=Path)
    mode.add_argument("--wifi-trace", action="store_true")
    args = parser.parse_args()
    stage(args.source, args.output, args.cache, args.daemon_log, args.tee_nodes, args.apex_lookup,
          args.full_boot_log, args.surfaceflinger_backtrace, args.mali_node, args.ion_node, args.audio_library,
          args.arm32_base_library, args.zygote_trace, args.post_dexopt_trace, args.persistent_node,
          args.watchdog_capture, args.watchdog_resample, args.wifi_trace)
