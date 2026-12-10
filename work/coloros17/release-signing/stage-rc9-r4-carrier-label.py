"""Use Android's real carrier-name resolver when the RC9 Oplus tracker is absent."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


HERE = Path(__file__).resolve().parent
SOURCE_JAR = "e9a3972b13dc62ffa4d48e011554803f654aad02c9c9ce219eb2821cbb05759f"
PACKAGE = "com/android/internal/telephony"
TRACKER = PACKAGE + "/ServiceStateTracker.smali"
EXT = "L" + PACKAGE + "/IOplusServiceStateTracker;"
METHOD = ".method public blacklist updateCarrierDisplayName()V"
HOOK = f"    invoke-interface {{v0}}, {EXT}->isNotNeedToUpdateSpn()Z"
RESOLVE = f"    iget-object v0, p0, L{PACKAGE}/ServiceStateTracker;->mCdnr:L{PACKAGE}/cdnr/CarrierDisplayNameResolver;"
JAVA = ["java", "-cp", "/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/apktool.jar"]
SOURCE_META = "6fba7b2f55a560bc0bb4f2e3ed29261912095d14319ab3d84dcbb083af3a3940"
PATCHED_JAR = "8e358c1ca0f89bde81fa5b186d6da8fc778b4b2bb4ec7440e206d5231f82454f"
FINGERPRINT = "OnePlus/CPH2747EEA/OP611FL1:17/CP2A.260605.016/B.R4T3.13ebdb6_12c69f3_12baa91:user/release-keys"


def patch(source):
    start = source.index(METHOD + "\n")
    end = source.index(".end method", start)
    method = source[start:end]
    if method.count(HOOK) != 1 or method.count(RESOLVE) != 1 or ":rc9_cdnr" in method:
        raise ValueError("Unexpected RC9 carrier-display dispatch")
    guard = f"    sget-object v1, {EXT}->DEFAULT:{EXT}\n\n    if-eq v0, v1, :rc9_cdnr\n\n"
    revised = method.replace(HOOK, guard + HOOK).replace(RESOLVE, "    :rc9_cdnr\n" + RESOLVE)
    return source[:start] + revised + source[end:]


def build(original, target):
    if sha256(original.read_bytes()).hexdigest() != SOURCE_JAR:
        raise ValueError("Expected the r4 signal-bars, hangup and initial-attach framework")
    builder = runpy.run_path(str(HERE / "build-rc9-fingerprint-enrollment.py"))
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    disasm = JAVA + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    asm = JAVA + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    with tempfile.TemporaryDirectory(prefix="rc9-r4-carrier-label-") as folder, ZipFile(original) as archive:
        tmp = Path(folder)
        name, = builder["find_targets"](archive, dex, {TRACKER})
        source, output = tmp / "source", tmp / "checked"
        old, new = tmp / "old.dex", tmp / "new.dex"
        old.write_bytes(archive.read(name))
        dex["verify_dex"](old.read_bytes())
        subprocess.run([*disasm, "-o", source, old], check=True)
        before = builder["inventory"](source, dex)
        hook = source / PACKAGE / "IOplusServiceStateTracker.smali"
        impl = hook.with_name("IOplusServiceStateTracker$1.smali")
        skip = dex["methods"](hook.read_text())[".method public blacklist isNotNeedToUpdateSpn()Z"]
        if "const/4 p0, 0x1" not in skip or "return p0" not in skip or "isNotNeedToUpdateSpn" in impl.read_text():
            raise ValueError("The default implementation no longer suppresses updates")
        resolver = (source / PACKAGE / "cdnr/CarrierDisplayNameResolver.smali").read_text()
        decision = dex["methods"](resolver)[".method private blacklist resolveCarrierDisplayName()V"]
        for token in ("getCarrierDisplayNameFromEf()", "getOutOfServiceDisplayName(", "getCarrierDisplayNameFromWifiCallingOverride(", "getCombinedRegState("):
            if token not in decision:
                raise ValueError(f"Missing carrier resolver path {token}")
        tracker = source / TRACKER
        current = tracker.read_text()
        changed = patch(current)
        builder["verify_patch"](current, changed, ["updateCarrierDisplayName()V"], [], dex)
        tracker.write_text(changed)
        intended = builder["inventory"](source, dex)
        if builder["differing_keys"](before, intended) != {TRACKER}:
            raise ValueError("Unrelated class changed")
        subprocess.run([*asm, "-o", new, source], check=True)
        payload = new.read_bytes()
        dex["verify_dex"](payload)
        if payload[:8] != old.read_bytes()[:8]:
            raise ValueError("Unexpected DEX version")
        subprocess.run([*disasm, "-o", output, new], check=True)
        checked = builder["inventory"](output, dex)
        if checked != intended:
            raise ValueError(f"Round-trip difference: {sorted(builder['differing_keys'](checked, intended))[:5]}")
        builder["write_jar"](archive, target, {name: payload}, {name: {}}, dex)
        print(f"Verified one changed method and {len(intended)-1} unrelated classes in {name}; all other JAR members unchanged")
        print(sha256(target.read_bytes()).hexdigest(), target)


def package(original, candidate, target):
    data = candidate.read_bytes()
    if sha256(original.read_bytes()).hexdigest() != SOURCE_JAR or sha256(data).hexdigest() != PATCHED_JAR:
        raise ValueError("Expected exact baseline and validated candidate")
    verity = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))["verity_metadata"]
    if sha256(verity(original.read_bytes())).hexdigest() != SOURCE_META:
        raise ValueError("Original verity tree differs from the live framework baseline")
    meta = verity(data)
    # Reuse the r4 read-only pair mount and its partial-failure handling under a separate ID.
    mount = (HERE.parent / "runtime-fix/rc9-sensor-bridge/apply-backlight.sh").read_text()
    for old, new in (("services.jar", "telephony-common.jar"), ("brightness.sha256", "payload.sha256"),
                     ("0143db68efa1e109c01a142d1b01170236aa41d5dda7f414a89e77981831fe65", SOURCE_JAR),
                     ("f4ca30eb0828b9de00dae236bc6cca2420ec589fc2a633a893355ff2dc69dca8", SOURCE_META)):
        if old not in mount:
            raise ValueError(f"Changed mount template, missing {old}")
        mount = mount.replace(old, new)
    prop = """id=p3s_rc9_carrier_label
name=SM-G998B RC9 carrier display name
version=1.0
versionCode=1
author=SM-G998B ColorOS port
description=Uses the standard carrier name resolver when the donor telephony extension is absent.
"""
    boot = f"""#!/system/bin/sh
set -eu
[ "$(getprop ro.build.fingerprint)" = "{FINGERPRINT}" ] || exit 0
nsenter -t 1 -m -- sh "${{0%/*}}/apply-label.sh"
"""
    install = f"""[ "$(getprop ro.boot.em.model)" = SM-G998B ] || abort "Expected SM-G998B"
[ "$(getprop ro.build.fingerprint)" = "{FINGERPRINT}" ] || abort "Expected the RC9 build"
[ "$(getenforce)" = Enforcing ] || abort "Expected enforcing SELinux"
(cd "$MODPATH" && sha256sum -c payload.sha256) || abort "Framework payload verification failed"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/apply-label.sh" 0 0 0755
"""
    manifest = f"{PATCHED_JAR}  telephony-common.jar\n{sha256(meta).hexdigest()}  telephony-common.jar.fsv_meta\n"
    members = {"module.prop": prop.encode(), "skip_mount": b"", "customize.sh": install.encode(),
               "post-fs-data.sh": boot.encode(), "apply-label.sh": mount.encode(), "payload.sha256": manifest.encode(),
               "telephony-common.jar": data, "telephony-common.jar.fsv_meta": meta}
    with ZipFile(target, "x", compression=ZIP_DEFLATED, compresslevel=3) as out:
        for name, value in members.items():
            out.writestr(name, value)
    with ZipFile(target) as check:
        if check.testzip() or check.namelist() != list(members) or any(check.read(key) != value for key, value in members.items()):
            raise ValueError("Packaged module verification failed")
    print("Module SHA256", sha256(target.read_bytes()).hexdigest(), target)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("target", type=Path)
    cli.add_argument("--module", type=Path)
    args = cli.parse_args()
    build(args.source, args.target)
    if args.module:
        package(args.source, args.target, args.module)
