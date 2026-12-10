"""Restore Android manual PLMN/RAN dispatch when RC9 has the empty donor extension."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


HERE = Path(__file__).resolve().parent
LABEL = runpy.run_path(str(HERE / "stage-rc9-r4-carrier-label.py"))
PKG = LABEL["PACKAGE"]
PHONE = PKG + "/Phone.smali"
METHOD = "selectNetworkManually(Lcom/android/internal/telephony/OperatorInfo;ZLandroid/os/Message;)V"
EXT = f"L{PKG}/IOplusNetworkSelectManager;"
CI = f"L{PKG}/CommandsInterface;"
PROTO = "(Ljava/lang/String;ILandroid/os/Message;)V"
VERIFIED_JAR = "5d94dd457420078c7fe6faeeb11f964b45432707acfb83be6fc69328e6a9c384"


def build(source, output):
    if sha256(source.read_bytes()).hexdigest() != LABEL["PATCHED_JAR"]:
        raise ValueError("Expected the verified RC9 r4 carrier-name framework")
    builder = runpy.run_path(str(HERE / "build-rc9-fingerprint-enrollment.py"))
    helpers = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    disasm = LABEL["JAVA"] + ["com.android.tools.smali.baksmali.Main", "disassemble", "-j", "4"]
    asm = LABEL["JAVA"] + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "-j", "4"]
    with ZipFile(source) as archive, tempfile.TemporaryDirectory(prefix="rc9-jazz-") as tmp:
        folder = Path(tmp)
        name, = builder["find_targets"](archive, helpers, {PHONE})
        old, new = folder / "original.dex", folder / "fixed.dex"
        old.write_bytes(archive.read(name))
        helpers["verify_dex"](old.read_bytes())
        tree, checked = folder / "source", folder / "checked"
        subprocess.run([*disasm, "-o", tree, old], check=True)
        before = builder["inventory"](tree, helpers)
        ext = tree / PKG / "IOplusNetworkSelectManager.smali"
        default = helpers["methods"](ext.read_text())[".method public blacklist selectNetworkManually" + PROTO]
        if "return-void" not in default or "invoke-" in default or "selectNetworkManually" in ext.with_name("IOplusNetworkSelectManager$1.smali").read_text():
            raise ValueError("The vendor default is no longer a no-op")
        ci_method = "setNetworkSelectionModeManual" + PROTO
        if ci_method not in (tree / PKG / "CommandsInterface.smali").read_text():
            raise ValueError("The standard radio command is unavailable")
        phone = tree / PHONE
        original = phone.read_text()
        start = original.index(".method public greylist " + METHOD)
        end = original.index(".end method", start)
        method = original[start:end]
        invoke = f"    invoke-interface {{v1, v2, p1, p3}}, {EXT}->selectNetworkManually{PROTO}"
        if method.count("    .registers 7") != 1 or method.count(invoke) != 1 or " v3" in method:
            raise ValueError("Unexpected RC9 Phone.selectNetworkManually layout")
        manual = f"""    sget-object v3, {EXT}->DEFAULT:{EXT}
    if-ne v1, v3, :rc9_oplus_selection
    iget-object v3, p0, L{PKG}/Phone;->mCi:{CI}
    invoke-interface {{v3, v2, p1, p3}}, {CI}->{ci_method}
    goto :rc9_selection_submitted
    :rc9_oplus_selection
{invoke}
    :rc9_selection_submitted"""
        revised = method.replace("    .registers 7", "    .registers 8").replace(invoke, manual)
        patched = original[:start] + revised + original[end:]
        builder["verify_patch"](original, patched, [METHOD], [], helpers)
        phone.write_text(patched)
        intended = builder["inventory"](tree, helpers)
        if builder["differing_keys"](before, intended) != {PHONE}:
            raise ValueError("Unexpected class change")
        subprocess.run([*asm, "-o", new, tree], check=True)
        payload = new.read_bytes()
        helpers["verify_dex"](payload)
        subprocess.run([*disasm, "-o", checked, new], check=True)
        if builder["inventory"](checked, helpers) != intended:
            raise ValueError("Reassembled DEX differs from the audited instructions")
        builder["write_jar"](archive, output, {name: payload}, {name: {}}, helpers)
    print("Verified the default fallback, preserved vendor dispatch and checked the DEX round trip.", flush=True)
    print(sha256(output.read_bytes()).hexdigest(), output, flush=True)


def package(label_module, candidate, output):
    if sha256(label_module.read_bytes()).hexdigest() != "d905b606eada16e2fbe697d4284103cca1fb931589270f6b255c5bdee79e9a51":
        raise ValueError("Expected the original systemless RC9 r4 carrier repair")
    data = candidate.read_bytes()
    if sha256(data).hexdigest() != VERIFIED_JAR:
        raise ValueError("The candidate differs from the checked DEX round trip")
    meta = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))["verity_metadata"](data)
    with ZipFile(label_module) as old:
        members = {name: old.read(name) for name in old.namelist()}
    members["module.prop"] = members["module.prop"].replace(b"version=1.0", b"version=1.1").replace(
        b"versionCode=1\n", b"versionCode=2\n").replace(b"carrier display name", b"carrier name and network selection")
    members["telephony-common.jar"] = data
    members["telephony-common.jar.fsv_meta"] = meta
    members["payload.sha256"] = f"{VERIFIED_JAR}  telephony-common.jar\n{sha256(meta).hexdigest()}  telephony-common.jar.fsv_meta\n".encode()
    boot = f"""#!/system/bin/sh
set -eu
folder=/data/adb/modules/p3s_rc9_carrier_label
[ "$(getprop ro.boot.em.model)" = SM-G998B ] || exit 1
[ "$(getprop ro.build.fingerprint)" = "{LABEL['FINGERPRINT']}" ] || exit 1
[ ! -e "$folder/disable" ] || exit 0
/data/adb/ksu/bin/busybox nsenter -t 1 -m -- /system/bin/sh "$folder/apply-label.sh"
"""
    members["post-fs-data.sh"] = boot.encode()
    members["post-mount.sh"] = boot.encode()
    members["customize.sh"] += b'\nset_perm "$MODPATH/post-mount.sh" 0 0 0755\n'
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for name, value in members.items():
            archive.writestr(name, value)
    with ZipFile(output) as archive:
        if archive.testzip() or any(archive.read(name) != value for name, value in members.items()):
            raise ValueError("Module readback failed")
    print("Module SHA256", sha256(output.read_bytes()).hexdigest(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--package", type=Path, metavar="ORIGINAL_LABEL_MODULE")
    args = parser.parse_args()
    if args.package:
        package(args.package, args.source, args.output)
    else:
        build(args.source, args.output)
