"""Prepare the no-wipe native sensor, panel, fingerprint and wake update for RC9 r4."""
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ASSETS = HERE / "rc9-native-hardware"
PROJECT = HERE.parent
AUDIT = PROJECT.parents[1] / "outputs/SM-G998B-RC9-reinstall-live/hardware-audit"
RELEASES = Path("/mnt/d/Codex-ROM/p3s/releases")
SOURCES = {
    "system": RELEASES / "SM-G998B-RC9-r4-jazz-system/system.img",
    "vendor": RELEASES / "SM-G998B-RC9-r4-dual-sim/vendor.img",
    "odm": RELEASES / "SM-G998B-RC9-fingerprint-visibility-20261204/odm.img",
}
BEFORE = {
    "system": "149fe2972f7653648ab3ae10066e10fc1a150c7cd58fab372ce729a887120c5e",
    "vendor": "11f18471a7fe0fb54670a7d056ec413154e8138bc4acf6ab7766086abefe7c88",
    "odm": "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f",
}
FILE_HASHES = {
    "services.jar": "c4152466fb61db2733c1e9fe0450146c58da819392fe84dec1ba596eb2e508e5",
    "services.jar.fsv_meta": "b96e8c269662b8ada7554e9da39570649959cccbc817e8205bdf32cd39831d7d",
    "sensors.sensorhub.so": "d913239d6c00ed04e09b2577d5e3d342615c4aaec2134cc38c697a93326b9cf1",
    "wake.jar": "e5e4750d4652b004bd5766c031f547b1d1f987f3fdb4ed2395b06bcbe4ed1a62",
}
DISPLAY = AUDIT / "rc9-r4-keyguard-panel/SM-G998B-ColorOS-RC9-r4-Sensors-Backlight-Keyguard-KSU.zip"
WAKE = AUDIT / "SM-G998B-RC9-r4-double-tap-wake-v1.3-KSU.zip"
SYSTEM_FS = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))


def payload(name):
    with ZipFile(WAKE if name == "wake.jar" else DISPLAY) as archive:
        data = archive.read(name)
    if sha256(data).hexdigest() != FILE_HASHES[name]:
        raise ValueError(f"Hardware payload differs from test: {name}")
    return data


def touch_policy(baseline, cil_sources):
    """Preserve the stock file decisions for the exact sysfs attributes the worker observes."""
    query = PROJECT / "policy-release/runtime-audit/query-policy"
    names = set()
    for path in cil_sources:
        names.update(re.findall(r"^\(type ([A-Za-z0-9_]+)\)", path.read_text(), re.M))
    def ask(policy, lines):
        response = subprocess.run([query, policy], input="".join(lines), text=True,
                                  capture_output=True, check=True).stdout
        return {k: v for k, v, *_ in (line.split("\t") for line in response.splitlines())}
    matched = ask(baseline, (f"match\t{n}\tdomain\t{n}\n" for n in sorted(names)))
    domains = [n for n in sorted(names) if matched.get(n) == "match"]
    if not {"system_server", "hal_fingerprint_default", "untrusted_app", "init"} <= set(domains):
        raise ValueError("Incomplete baseline domain inventory")
    perms = ("ioctl read write create getattr setattr lock relabelfrom relabelto append map unlink link "
             "rename execute quotaon mounton audit_access open execmod watch watch_mount watch_sb "
             "watch_with_perm watch_reads execute_no_trans entrypoint").split()
    def decisions(policy, target):
        rows = ask(policy, (f"permit\t{d}:{p}\tu:r:{d}:s0\tu:object_r:{target}:s0\tfile\t{p}\n"
                            for d in domains for p in perms))
        if len(rows) != len(domains) * len(perms) or set(rows.values()) != {"denied", "allowed"}:
            raise ValueError("Could not verify every original touch-status permission")
        return rows
    source = decisions(baseline, "sysfs")
    extra = []
    for d in domains:
        rights = [p for p in perms if source[d + ":" + p] == "allowed"]
        if rights:
            extra.append(f"(allow {d} p3s_hw_touch_info (file ({' '.join(rights)})))")
    # These exact nodes had the generic sysfs label on the target. The other two input
    # name files already have Samsung's sysfs_ss_writable label and are kept as-is.
    paths = ["/devices/platform/gpio_keys/input/input0/name",
             "/devices/platform/acpm_mfd_bus@15960000/i2c-20/20-001f/s2mps23-power-keys/input/input1/name",
             "/devices/platform/105e0000.hsi2c/i2c-7/7-0056/input/input10/name"]
    paths += [f"/devices/virtual/input/input{i}/name" for i in (2, 3, 4, 5, 6, 13)]
    tsp = "/devices/platform/105d0000.hsi2c/i2c-6/6-0048/input"
    paths += [f"{tsp}/input{i}/name" for i in (7, 8, 9)]
    paths.append(tsp + "/input7/secure_touch_enable")
    for path in paths:
        extra.append(f'(genfscon sysfs "{path}" file (u object_r p3s_hw_touch_info ((s0) (s0))))')
    def limit_inherited(policy):
        actual = decisions(policy, "p3s_hw_touch_info")
        restrictions = []
        for d in domains:
            gained = []
            for p in perms:
                key = d + ":" + p
                if source[key] == "allowed" and actual[key] != "allowed":
                    raise ValueError(f"Original Samsung status access lost: {key}")
                if source[key] == "denied" and actual[key] == "allowed":
                    gained.append(p)
            if gained:
                restrictions.append(f"(deny {d} p3s_hw_touch_info (file ({' '.join(gained)})))")
        return ("\n".join(restrictions) + "\n").encode() if restrictions else b""
    return ("\n".join(extra) + "\n").encode(), limit_inherited


def stage_system(out):
    jar = payload("services.jar")
    sidecar = payload("services.jar.fsv_meta")
    if SYSTEM_FS["verity_metadata"](jar) != sidecar:
        raise ValueError("Fingerprint/backlight framework has incorrect fs-verity metadata")
    root = Path("system/framework")
    def replace(before):
        expected = {"services.jar": "0143db68efa1e109c01a142d1b01170236aa41d5dda7f414a89e77981831fe65",
                    "services.jar.fsv_meta": "f4ca30eb0828b9de00dae236bc6cca2420ec589fc2a633a893355ff2dc69dca8"}
        for name, digest in expected.items():
            if SYSTEM_FS["digest"](before / root / name) != digest:
                raise ValueError(f"Unexpected baseline {name}")
        contexts = Path("system/etc/selinux/plat_file_contexts")
        ueventd = Path("system/etc/ueventd.rc")
        label = b"/dev/\\.p3s_rc9_wake(/.*)? u:object_r:p3s_hw_wake_state:s0\n"
        hub = b"/sys/devices/platform/11ec0000.spi/spi_master/spi7/spi7.0/iio:device*"
        attrs = [b"/dev/batch_io 0600 system system\n", b"/dev/iio:device* 0660 system system\n"]
        attrs += [hub + b" " + name + b" 0660 system system\n" for name in (b"buffer/enable", b"buffer/length", b"poll_delay")]
        return {root / "services.jar": jar, root / "services.jar.fsv_meta": sidecar,
                contexts: (before / contexts).read_bytes().rstrip(b"\n") + b"\n" + label,
                ueventd: (before / ueventd).read_bytes().rstrip(b"\n") + b"\n" + b"".join(attrs)}
    additions = {
        root / "p3s-native-wake.jar": payload("wake.jar"),
        Path("system/etc/init/p3s-native-hardware.rc"): (ASSETS / "wake.rc").read_bytes(),
        Path("system/etc/p3s-native-wake"): None,
        Path("system/etc/p3s-native-wake.sh"): (ASSETS / "wake.sh").read_bytes(),
    }
    SYSTEM_FS["stage"](SOURCES["system"], None, out / "system.img", prepare_replacements=replace,
                       additions=additions, source_sha256=BEFORE["system"],
                       source_telephony_sha256="5d94dd457420078c7fe6faeeb11f964b45432707acfb83be6fc69328e6a9c384")


def stage_ext4(out, part):
    helpers = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
    ext, stage, audio = (helpers[k] for k in ("EXT4", "STAGE", "AUDIO"))
    source = SOURCES[part]
    audio["check_digest"](source, BEFORE[part])
    core, size, _ = ext["RC5"][part]
    with tempfile.TemporaryDirectory(prefix=f"rc9-hardware-{part}-") as folder:
        tmp = Path(folder)
        base, new = tmp / "before.img", tmp / f"{part}.img"
        with source.open("rb") as src, base.open("xb") as dst:
            while dst.tell() < core:
                dst.write(src.read(min(8 << 20, core - dst.tell())))
            old_tail = src.read()
        avb, builder, salt = ext["tail_descriptor"](stage["AVBTOOL"], base, old_tail, part)
        shutil.copyfile(base, new)
        if part == "vendor":
            path = "/lib64/sensors.sensorhub.so"
            original = stage["cat"](base, path)
            data = payload("sensors.sensorhub.so")
            if sha256(original).hexdigest() != "482d4bfe9db9a9e8d8b4c9bfea9a82f6d55f8d9b764968a07fd0ce94a8e3c2e4" or len(original) != len(data):
                raise ValueError("Vendor HAL baseline mismatch")
            blocks = [int(b) for b in subprocess.check_output(["debugfs", "-R", f"blocks {path}", base],
                                                                stderr=subprocess.DEVNULL).split()]
            if len(blocks) != (len(data) + 4095) // 4096 or len(blocks) != len(set(blocks)):
                raise ValueError("Unexpected sensor HAL allocation")
            with new.open("r+b") as image:
                for index, block in enumerate(blocks):
                    start = index * 4096
                    old = original[start:start + 4096]
                    patch = data[start:start + 4096]
                    image.seek(block * 4096)
                    if image.read(len(old)) != old:
                        raise ValueError("File extent order or contents changed")
                    if patch != old:
                        image.seek(block * 4096)
                        image.write(patch)
            if stage["cat"](new, path) != data:
                raise ValueError("Vendor HAL readback failed")
        else:
            pins = [(d, audio["WORKSPACE"] / p) for d, p in
                    (line.split(maxsplit=1) for line in audio["INPUT_PINS"].read_text().splitlines())]
            if len(pins) != 11 or pins[0][0] != audio["COMPILER_SHA"]:
                raise ValueError("Wrong policy compiler input set")
            for digest, path in pins:
                audio["check_digest"](path, digest)
            compiler, inputs = pins[0][1], [p for _, p in pins[1:-1]]
            cil = tmp / "baseline.cil"
            cil.write_bytes(stage["cat"](base, "/etc/selinux/odm_sepolicy.cil"))
            baseline = audio["compile_policy"](compiler, inputs, cil)
            if baseline.read_bytes() != stage["cat"](base, "/etc/selinux/precompiled_sepolicy"):
                raise ValueError("Strict compiler cannot reproduce current policy")
            new_cil = tmp / "hardware.cil"
            extra, excess_permissions = touch_policy(baseline, [*inputs, cil])
            new_cil.write_bytes(cil.read_bytes().rstrip(b"\n") + b"\n" + (ASSETS / "hardware.cil").read_bytes() + b"\n" + extra)
            policy = audio["compile_policy"](compiler, inputs, new_cil)
            remove_inherited = excess_permissions(policy)
            if remove_inherited:
                with new_cil.open("ab") as stream:
                    stream.write(remove_inherited)
                policy = audio["compile_policy"](compiler, inputs, new_cil)
            if excess_permissions(policy):
                raise ValueError("Access drift remains for Samsung status nodes")
            subprocess.run([PROJECT / "policy-release/check-release-policy", policy, "--require-enforcing"], check=True)
            updates = {"odm_sepolicy.cil": new_cil, "precompiled_sepolicy": policy}
            for rel, data_path in updates.items():
                if data_path.stat().st_size == 0:
                    raise ValueError(f"Empty policy output {rel}")
            edits, _ = ext["install"](new, base, updates, part, tmp,
                                      expected_hashes={k: audio["digest"](p) for k, p in updates.items()})
            stage["audit_tree"](base, new, edits, tmp)
        subprocess.run(["e2fsck", "-fn", new], check=True)
        _, new_core, tail = ext["AVB_BUILD"]["make_hashtree_tail"](avb, builder, new, part, salt)
        if new_core != core or len(tail) != len(old_tail) or core + len(tail) != size:
            raise ValueError(f"Changed {part} geometry")
        with new.open("ab") as dst:
            dst.write(tail)
        subprocess.run([sys.executable, stage["AVBTOOL"], "verify_image", "--image", new], check=True)
        with new.open("rb") as src, (out / f"{part}.img").open("xb") as dst:
            shutil.copyfileobj(src, dst, 8 << 20)


if __name__ == "__main__":
    action, destination = sys.argv[1:]
    out = Path(destination)
    out.mkdir(parents=True, exist_ok=True)
    if action == "system":
        stage_system(out)
    elif action in {"vendor", "odm"}:
        stage_ext4(out, action)
    else:
        raise SystemExit(f"Unknown build action {action}")
