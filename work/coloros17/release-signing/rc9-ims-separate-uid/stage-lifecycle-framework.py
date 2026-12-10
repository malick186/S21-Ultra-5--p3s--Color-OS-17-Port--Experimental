"""Build the pinned RC9 SystemServer startup hook as an offline JAR."""

import argparse
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import zipfile


SOURCE_SHA = "c4152466fb61db2733c1e9fe0450146c58da819392fe84dec1ba596eb2e508e5"
CLASS = "com/android/server/SystemServer.smali"
ANCHOR = (
    "    invoke-direct {v1, v3}, Lcom/android/server/SystemServer;->startApexServices"
    "(Lcom/android/server/utils/TimingsTraceAndSlog;)V"
)
METHOD = """
.method private p3sStartImsRouting()V
    .locals 1
    iget-object v0, p0, Lcom/android/server/SystemServer;->mSystemContext:Landroid/content/Context;
    invoke-static {v0}, Lcom/p3s/epdg/Rc9ImsRouting;->start(Landroid/content/Context;)V
    return-void
.end method
"""


def stage(source, lifecycle_dex, apktool, output):
    if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE_SHA:
        raise ValueError("Source services.jar differs from the live RC9 r4 JAR")
    scripts = Path(__file__).resolve().parents[1]
    helpers = runpy.run_path(str(scripts / "build-rc9-fingerprint-enrollment.py"))
    dex_tools = runpy.run_path(str(scripts / "build-rc9-exynos-incoming-call-classpath.py"))
    defs = helpers["class_definitions"]
    overlay = lifecycle_dex.read_bytes()
    added = set(defs(overlay))
    if b"com/p3s/epdg/Rc9ImsRouting.smali" not in added:
        raise ValueError("Lifecycle DEX lacks the Android startup entry point")
    if not all(name.startswith(b"com/p3s/epdg/") for name in added):
        raise ValueError("Unexpected class outside the lifecycle package")
    smali_tool = "com.android.tools.smali.smali.Main"
    baksmali_tool = "com.android.tools.smali.baksmali.Main"
    with tempfile.TemporaryDirectory(prefix="rc9-ims-framework-") as scratch, zipfile.ZipFile(source) as jar:
        root = Path(scratch)
        dexes = sorted(name for name in jar.namelist() if name.startswith("classes") and name.endswith(".dex"))
        inventory = {name: set(defs(jar.read(name))) for name in dexes}
        if any(added & names for names in inventory.values()):
            raise ValueError("Lifecycle DEX would replace an existing class")
        selected, = (name for name, classes in inventory.items() if CLASS.encode() in classes)
        original = root / selected
        original.write_bytes(jar.read(selected))
        disassembly = root / "before"
        subprocess.run(["java", "-cp", apktool, baksmali_tool, "disassemble", original, "-o", disassembly],
                       check=True)
        target = disassembly / CLASS
        start = target.read_text(encoding="utf-8")
        run = start.index(".method private run()V\n")
        end = start.index(".end method", run)
        method = start[run:end]
        if method.count(ANCHOR) != 1 or "p3sStartImsRouting" in start:
            raise ValueError("The pinned SystemServer startup site did not match")
        method = method.replace(ANCHOR, ANCHOR +
                                "\n\n    invoke-direct {v1}, Lcom/android/server/SystemServer;->p3sStartImsRouting()V")
        target.write_text(start[:run] + method + start[end:] + METHOD, encoding="utf-8")
        candidate = root / "new.dex"
        subprocess.run(["java", "-cp", apktool, smali_tool, "assemble", "--api", "29", disassembly,
                        "-o", candidate], check=True)
        rebuilt = candidate.read_bytes()
        if rebuilt[:8] != original.read_bytes()[:8]:
            raise ValueError("The SystemServer DEX encoding changed")
        if set(defs(rebuilt)) != inventory[selected]:
            raise ValueError("The patched SystemServer DEX changed its defined classes")
        candidate_dump = root / "after"
        subprocess.run(["java", "-cp", apktool, baksmali_tool, "disassemble", candidate,
                        "-o", candidate_dump], check=True)
        changed = []
        for original_smali in disassembly.rglob("*.smali"):
            name = original_smali.relative_to(disassembly)
            if str(name) == CLASS:
                hooked = (candidate_dump / name).read_text(encoding="utf-8")
                if hooked.count("->p3sStartImsRouting()V") != 1 or hooked.count(
                        "Lcom/p3s/epdg/Rc9ImsRouting;->start(Landroid/content/Context;)V") != 1:
                    raise ValueError("The expected startup hook is missing after assembly")
                continue
            if (helpers["normalized_class"](original_smali, dex_tools)
                    != helpers["normalized_class"](candidate_dump / name, dex_tools)):
                changed.append(str(name))
        if changed:
            raise ValueError(f"Smali assembly changed unexpected instructions: {changed[:10]}")
        position = f"classes{len(dexes) + 1}.dex"
        if position in jar.namelist():
            raise ValueError("The lifecycle DEX position is already occupied")
        with zipfile.ZipFile(output, "x") as target_jar:
            for entry in jar.infolist():
                target_jar.writestr(entry, rebuilt if entry.filename == selected else jar.read(entry))
            target_jar.writestr(position, overlay, compress_type=zipfile.ZIP_STORED)
    print(hashlib.sha256(output.read_bytes()).hexdigest(), output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "lifecycle_dex", "apktool", "output"):
        parser.add_argument(argument, type=Path)
    stage(**vars(parser.parse_args()))
