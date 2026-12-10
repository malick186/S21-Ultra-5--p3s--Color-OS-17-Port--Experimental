"""Build a lock-screen fingerprint panel repair against the r4 sensor/backlight JAR."""

import argparse
import copy
import hashlib
import re
import runpy
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
SOURCE_SHA256 = "c472e27e4ea5e8175157cfe698aacc39a82d5372522b882fc1e9dabd67b90bed"
SENSOR_MODULE_SHA256 = "01010bfe0e6d020b953d13f1f120100c996d53d54c7bab48585e206675982130"


def stage(original, target):
    if hashlib.sha256(original.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise ValueError("Expected the exact r4 sensor/backlight services.jar")
    panel = runpy.run_path(str(HERE / "patch-rc9-fingerprint-panel.py"))
    builder = runpy.run_path(str(HERE / "build-rc9-fingerprint-enrollment.py"))
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    apktool = builder["TOOLS"] / "apktool.jar"
    java = ["java", "-cp", apktool]
    disassemble = [*java, "com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    assemble = [*java, "com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    with tempfile.TemporaryDirectory(prefix="rc9-r4-keyguard-") as folder, ZipFile(original) as archive:
        tmp = Path(folder)
        tree, checked = tmp / "smali", tmp / "checked"
        old, new = tmp / "old.dex", tmp / "new.dex"
        old.write_bytes(archive.read("classes.dex"))
        dex["verify_dex"](old.read_bytes())
        subprocess.run([*disassemble, "-o", tree, old], check=True)
        before = builder["inventory"](tree, dex)
        auth = tree / panel["AUTH"]
        source = auth.read_text()
        call = "    invoke-static {p0, v0}, " + panel["PANEL"] + "->acquire(Ljava/lang/Object;Landroid/content/Context;)V"

        def patch_dispatch(method):
            tail = re.search(re.escape(call) + r"\s+(:\w+)\s+return-void\s+.end method", method)
            if not tail or method.count(call) != 1:
                raise ValueError("Unexpected panel dispatch in r4")
            return method.replace(call, panel["keyguard_dispatch"]().replace(":return_panel", tail[1]) + call)

        auth.write_text(panel["edit_method"](source, panel["ACQUIRE"], patch_dispatch))
        builder["verify_patch"](source, auth.read_text(), [panel["ACQUIRE"]], [], dex)
        helpers = panel["build_additions"](tmp, apktool)
        screen_off = panel["PACKAGE"] + "/P3sFingerprintPanel$ScreenOff.smali"
        (tree / screen_off).unlink()
        for name, contents in helpers.items():
            (tree / name).write_text(contents)
        intended = builder["inventory"](tree, dex)
        touched = set(helpers) | {panel["AUTH"], screen_off}
        if builder["differing_keys"](before, intended) != touched:
            raise ValueError("Unexpected fingerprint DEX class delta")
        subprocess.run([*assemble, "-o", new, tree], check=True)
        payload = new.read_bytes()
        dex["verify_dex"](payload)
        if payload[:8] != old.read_bytes()[:8]:
            raise ValueError("Unexpected DEX version")
        subprocess.run([*disassemble, "-o", checked, new], check=True)
        observed = builder["inventory"](checked, dex)
        if observed != intended:
            raise ValueError(f"DEX round-trip differences: {sorted(builder['differing_keys'](observed, intended))[:15]}")
        builder["write_jar"](archive, target, {"classes.dex": payload}, {"classes.dex": {}}, dex)
        print(f"Verified {len(intended) - len(helpers) - 1} other classes in classes.dex and all other JAR members")
        print(f"SHA256 {hashlib.sha256(target.read_bytes()).hexdigest()}  {target}")


def package(sensor_module, patched_jar, output):
    if hashlib.sha256(sensor_module.read_bytes()).hexdigest() != SENSOR_MODULE_SHA256:
        raise ValueError("Expected the intact r4 sensor/backlight v1 module")
    framework = patched_jar.read_bytes()
    verity = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))["verity_metadata"](framework)
    updates = {"services.jar": framework, "services.jar.fsv_meta": verity}
    updates["brightness.sha256"] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in updates.items()).encode()
    with ZipFile(sensor_module) as base:
        if hashlib.sha256(base.read("services.jar")).hexdigest() != SOURCE_SHA256:
            raise ValueError("Sensor module did not contain the expected parent framework")
        props = base.read("module.prop").decode()
        if props.count("version=1.0\nversionCode=1\n") != 1:
            raise ValueError("Unexpected module version")
        updates["module.prop"] = props.replace("version=1.0\nversionCode=1\n", "version=1.1\nversionCode=2\n").replace(
            "Samsung backlight.", "Samsung backlight. Re-arms the awake fingerprint panel during genuine keyguard authentication.").encode()
        with ZipFile(output, "x") as out:
            for info in base.infolist():
                data = updates[info.filename] if info.filename in updates else base.read(info.filename)
                out.writestr(copy.copy(info), data, compresslevel=3)
        with ZipFile(output) as check:
            if check.testzip() or check.namelist() != base.namelist():
                raise ValueError("Assembled module failed verification")
            for name in base.namelist():
                if check.read(name) != (updates[name] if name in updates else base.read(name)):
                    raise ValueError(f"Unexpected packaged contents for {name}")
    print(f"Module SHA256 {hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("target", type=Path)
    cli.add_argument("--sensor-module", type=Path)
    cli.add_argument("--module-output", type=Path)
    args = cli.parse_args()
    if bool(args.sensor_module) != bool(args.module_output):
        cli.error("Supply the sensor module and a new output together")
    stage(args.source, args.target)
    if args.sensor_module:
        package(args.sensor_module, args.target, args.module_output)
