"""Build the exact RC9 IMS trial startup repair without touching Data."""

import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
BASE = runpy.run_path(str(HERE / "stage-lifecycle-images.py"))
SYSTEM = BASE["SYSTEM"]
OLD = {
    "system": "cd250573d2af19194b0624c9a06ed9d0c0655ca5cb5c992a290acd5e66dbcf9e",
    "odm": "44ee39195ae4009761550dc9f218359d7299de5661a7bb68e816f309f951230b",
}
ATTACH_BASE = {
    "system": "87e552805e559513d41c224286cfd95db39dc58956e4ea8e12b46f9154ab038f",
    "odm": "3437961e87d5acb12f01418ff3be2cbc8ff8e1db34424f923d8ffc3023ca01b3",
}
FRAMEWORK = "49fb44f6a9fac3e046055db9b843381e154bbf13dd79197710bb9bc79f68e341"
META = "31438af885be0699fde47dfbcf48502dc1752a165dcb650a7ba2cc67fb53a92b"
REL = Path("system/framework/framework.jar")
METHODS = {
    "<init>()V",
    "get(Ljava/lang/String;)Ljava/lang/String;",
    "get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
    "getBoolean(Ljava/lang/String;Z)Z",
    "getCountryIso()Ljava/lang/String;",
    "getInt(Ljava/lang/String;I)I",
    "set(Ljava/lang/String;Ljava/lang/String;)V",
}


def build_bridge(release, scratch, use_android_getter=False):
    donor = release / "additive-routing/SemSystemProperties-donor.smali"
    smali = donor.read_text()
    sections = list(re.finditer(r"(?ms)^\.method ([^\n]+)\n.*?^\.end method\n", smali))
    chosen = {entry[1].split()[-1]: entry[0] for entry in sections if entry[1].split()[-1] in METHODS}
    if set(chosen) != METHODS or ".class public Landroid/os/SemSystemProperties;" not in smali:
        raise ValueError("Donor API did not match the required Samsung methods")
    if use_android_getter:
        getter = "get(Ljava/lang/String;)Ljava/lang/String;"
        if "Lio/mesalabs/unica/SamsungPropsHooks;->onSystemPropertiesGet" not in chosen[getter]:
            raise ValueError("Expected the MonsterROM-only hook in the original getter")
        chosen[getter] = (
            ".method public static whitelist " + getter + "\n"
            "    .registers 1\n"
            "    invoke-static {p0}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;\n"
            "    move-result-object p0\n"
            "    return-object p0\n"
            ".end method\n"
        )
    target = scratch / "smali/android/os/SemSystemProperties.smali"
    target.parent.mkdir(parents=True)
    target.write_text(".class public Landroid/os/SemSystemProperties;\n.super Ljava/lang/Object;\n\n"
                      + "\n".join(chosen.values()))
    dex = scratch / "samsung-properties.dex"
    subprocess.run(["java", "-cp", SYSTEM["TOOLS"] / "apktool.jar", "com.android.tools.smali.smali.Main",
                    "assemble", "--api", "29", scratch / "smali", "-o", dex], check=True)
    payload = dex.read_bytes()
    if b"ril.serialnumber" in payload:
        raise ValueError("Unexpected device-serial accessor")
    return payload


def system(release, output):
    helpers = runpy.run_path(str(SCRIPTS / "build-rc9-fingerprint-enrollment.py"))
    definitions = helpers["class_definitions"]
    old = release / "lifecycle-trial-images/system.img"
    with tempfile.TemporaryDirectory(prefix="rc9-ims-framework-class-") as folder:
        temp = Path(folder)
        bridge = build_bridge(release, temp)
        identity = b"android/os/SemSystemProperties.smali"
        if list(definitions(bridge)) != [identity]:
            raise ValueError("Unexpected Samsung compatibility DEX class inventory")

        def change(source):
            original = source / REL
            sidecar = original.with_suffix(".jar.fsv_meta")
            if SYSTEM["digest"](original) != FRAMEWORK or SYSTEM["digest"](sidecar) != META:
                raise ValueError("The installed RC9 framework or fs-verity metadata differs")
            if SYSTEM["verity_metadata"](original.read_bytes()) != sidecar.read_bytes():
                raise ValueError("The baseline fs-verity sidecar did not reproduce")
            candidate = temp / "framework.jar"
            with ZipFile(original) as before, ZipFile(candidate, "x") as after:
                dex_count = 0
                for item in before.infolist():
                    blob = before.read(item)
                    if re.fullmatch(r"classes(?:[0-9]+)?\.dex", item.filename):
                        if identity in set(definitions(blob)):
                            raise ValueError("Samsung properties class already present")
                        dex_count += 1
                    after.writestr(item, blob)
                addition = f"classes{dex_count + 1}.dex"
                if addition in before.namelist():
                    raise ValueError("Unexpected boot-class-path DEX order")
                after.writestr(addition, bridge, compress_type=ZIP_STORED)
            with ZipFile(original) as before, ZipFile(candidate) as after:
                if any(before.read(name) != after.read(name) for name in before.namelist()) or after.testzip():
                    raise ValueError("The original framework JAR entries were not preserved")
            payload = candidate.read_bytes()
            return {REL: payload, REL.with_suffix(".jar.fsv_meta"): SYSTEM["verity_metadata"](payload)}

        SYSTEM["stage"](old, None, output / "system.img", prepare_replacements=change,
                        source_sha256=OLD["system"], source_telephony_sha256=BASE["TELEPHONY"])


def attach_system(release, output):
    context = Path("system/etc/selinux/plat_property_contexts")
    key = b"persist.sys.ims.updater.last_update_check_time"

    def patch(before):
        contents = (before / context).read_bytes()
        if any(line.split()[:1] == [key] for line in contents.splitlines()):
            raise ValueError("An exact IMS updater property label is already present")
        entry = key + b" u:object_r:p3s_ims_updater_last_check_prop:s0 exact string\n"
        return {context: contents.rstrip() + b"\n" + entry}

    SYSTEM["stage"](release / "startup-repair-images/system.img", None, output / "system.img",
                    prepare_replacements=patch, source_sha256=ATTACH_BASE["system"],
                    source_telephony_sha256=BASE["TELEPHONY"])


def odm(release, output, attach=False):
    source = release / ("startup-repair-images" if attach else "lifecycle-trial-images") / "odm.img"
    expected = ATTACH_BASE["odm"] if attach else OLD["odm"]
    rules = HERE / ("ims-attach-repair.cil" if attach else "ims-startup-repair.cil")
    build_odm(source, expected, rules, output, verify_attach_policy if attach else None,
              reproduce_baseline=not attach)


def build_odm(source, expected, rules, output, verify_policy=None, reproduce_baseline=False):
    if SYSTEM["digest"](source) != expected:
        raise ValueError("The installed baseline ODM differs")
    helpers = runpy.run_path(str(SCRIPTS / "build-rc9-a2dp-fmq-odm.py"))
    ext, stage, audio = (helpers[key] for key in ("EXT4", "STAGE", "AUDIO"))
    core, image_size, _ = ext["RC5"]["odm"]
    original = source.read_bytes()
    with tempfile.TemporaryDirectory(prefix="rc9-ims-odm-startup-") as work:
        path = Path(work)
        before, after = path / "before.img", path / "odm.img"
        before.write_bytes(original[:core])
        avb, builder, salt = ext["tail_descriptor"](stage["AVBTOOL"], before, original[core:], "odm")
        pins = [(d, audio["WORKSPACE"] / p) for d, p in
                (line.split(maxsplit=1) for line in audio["INPUT_PINS"].read_text().splitlines())]
        for digest, file in pins:
            audio["check_digest"](file, digest)
        compiler, inputs = pins[0][1], [file for _, file in pins[1:-1]]
        baseline = path / "baseline.cil"
        baseline.write_bytes(stage["cat"](before, "/etc/selinux/odm_sepolicy.cil"))
        if reproduce_baseline:
            baseline_policy = audio["compile_policy"](compiler, inputs, baseline)
            if baseline_policy.read_bytes() != stage["cat"](before, "/etc/selinux/precompiled_sepolicy"):
                raise ValueError("Baseline policy was not reproduced")
        updated = path / "startup.cil"
        updated.write_bytes(baseline.read_bytes().rstrip() + b"\n" + rules.read_bytes())
        compiled = audio["compile_policy"](compiler, inputs, updated)
        subprocess.run([SCRIPTS.parent / "policy-release/check-release-policy", compiled,
                        "--require-enforcing"], check=True)
        if verify_policy is not None:
            verify_policy(compiled)
        shutil.copyfile(before, after)
        files = {"odm_sepolicy.cil": updated, "precompiled_sepolicy": compiled}
        edits, _ = ext["install"](after, before, files, "odm", path,
                                 expected_hashes={name: SYSTEM["digest"](p) for name, p in files.items()})
        stage["audit_tree"](before, after, edits, path)
        subprocess.run(["e2fsck", "-fn", after], check=True)
        _, new_core, tail = ext["AVB_BUILD"]["make_hashtree_tail"](avb, builder, after, "odm", salt)
        if new_core != core or len(tail) != image_size - core:
            raise ValueError("ODM partition geometry changed")
        with after.open("ab") as handle:
            handle.write(tail)
        subprocess.run([sys.executable, stage["AVBTOOL"], "verify_image", "--image", after], check=True)
        with after.open("rb") as src, (output / "odm.img").open("xb") as dst:
            shutil.copyfileobj(src, dst)
        print(SYSTEM["digest"](after), flush=True)


def verify_attach_policy(compiled):
    checker = SCRIPTS.parent / "policy-release/runtime-audit/query-policy"
    prop = "u:object_r:p3s_ims_updater_last_check_prop:s0"
    activity = "u:object_r:activity_service:s0"
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    epdg = "u:r:p3s_samsung_epdg:s0:c130,c257,c512,c768"
    decisions = [
        ("ims-activity", ims, activity, "service_manager", "find", "allowed"),
        ("epdg-activity", epdg, activity, "service_manager", "find", "allowed"),
        ("ims-timestamp", ims, prop, "property_service", "set", "allowed"),
        ("ims-timestamp-read", ims, prop, "file", "read", "allowed"),
        ("epdg-timestamp", epdg, prop, "property_service", "set", "denied"),
        ("shell-timestamp", "u:r:shell:s0", prop, "property_service", "set", "denied"),
        ("ims-generic", ims, "u:object_r:system_prop:s0", "property_service", "set", "denied"),
    ]
    request = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in decisions)
    measured = subprocess.run([checker, compiled], input=request, text=True,
                              capture_output=True, check=True).stdout
    actual = {line.split("\t")[0]: line.split("\t")[1] for line in measured.splitlines()}
    if actual != {row[0]: row[-1] for row in decisions}:
        raise ValueError(f"Unexpected compiled permission decisions:\n{measured}")
    print(measured, end="", flush=True)


if __name__ == "__main__":
    part, release_arg = sys.argv[1:3]
    attach = sys.argv[3:] == ["--attach"]
    release = Path(release_arg)
    output = release / ("attach-repair-images" if attach else "startup-repair-images")
    output.mkdir(exist_ok=True)
    if part == "system":
        (attach_system if attach else system)(release, output)
    elif part == "odm":
        odm(release, output, attach=attach)
    else:
        raise ValueError(f"Unknown image {part}")
