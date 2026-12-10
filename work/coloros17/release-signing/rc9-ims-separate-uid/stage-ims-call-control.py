"""Build a no-wipe RC9 IMS call-control install and exact rollback."""

import runpy
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
IMSD = runpy.run_path(str(HERE / "stage-imsd-restore.py"))
EPDG = IMSD["MODEM"]["SIM"]["EPDG"]
SYSTEM = IMSD["SYSTEM"]
SDK = EPDG["SDK"]
STEM = "call-control"
SYSTEM_SHA = "2ed4ff3ad4930d46e2ca16d475472c7eafe10ef1b95b6d309b17947c93fbde70"
ODM_SHA = "a9fd728c4f9cde05683002ebb1f1fa948bb33139ce833be5eed785b631043793"
DISPLAY_PRODUCT_SHA = "dcce39ef2d97cd8755de075bb634d6a6876d61791033f6f8261286e42e1fabb0"
WRAPPER = Path("com/sec/internal/helper/os/TelephonyManagerWrapper.smali")
HELPER = Path("com/p3s/ims/CallControl.smali")
OLD = "invoke-virtual {p0, p1}, Landroid/telephony/TelephonyManager;->checkCallControl(Ljava/lang/String;)Ljava/lang/String;"
NEW = "invoke-static {p0, p1}, Lcom/p3s/ims/CallControl;->check(Landroid/telephony/TelephonyManager;Ljava/lang/String;)Ljava/lang/String;"


def compile_helper(scratch):
    classes = scratch / "classes"
    classes.mkdir()
    subprocess.run(["javac", "--release", "8", "-cp", SDK / "android.jar", "-d", classes,
                    HERE / "CallControl.java"], check=True)
    dex = scratch / "helper-dex"
    dex.mkdir()
    subprocess.run([SDK / "d8", "--min-api", "34", "--lib", SDK / "android.jar", "--output", dex,
                    classes / HELPER.with_suffix(".class")], check=True)
    decoded = scratch / "helper"
    EPDG["APKS"]["smali"]("baksmali", "disassemble", "--sequential-labels", dex / "classes.dex",
                          "-o", decoded)
    if [path.relative_to(decoded) for path in decoded.rglob("*.smali")] != [HELPER]:
        raise ValueError("Unexpected call-control helper classes")
    return (decoded / HELPER).read_bytes()


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-call-control-") as directory:
        scratch = Path(directory)
        helper = compile_helper(scratch)

        def edit(tree):
            wrapper = tree / WRAPPER
            code = wrapper.read_text()
            if code.count(OLD) != 1 or (tree / HELPER).exists():
                raise ValueError("Unexpected IMS call-control interface")
            wrapper.write_text(code.replace(OLD, NEW))
            (tree / HELPER).parent.mkdir(parents=True, exist_ok=True)
            (tree / HELPER).write_bytes(helper)

        def replace(root):
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], IMSD["APK_SHA"], scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, edit),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {IMSD["IMS"]: apk}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=SYSTEM_SHA,
                        source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


def package(release, source, output, *, stem=STEM, baseline=SYSTEM_SHA, odm_source=None,
            odm_baseline=ODM_SHA):
    packaging = EPDG["STAGING"]["PACKAGING"]
    known = packaging["PINS"]["COMPANIONS"]
    companions = {
        "system_ext": known["system_ext"],
        "product": DISPLAY_PRODUCT_SHA,
        "my_product": known["my_product"],
        "vendor": "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134",
        "odm": odm_baseline,
    }
    sources = {"system": source}
    hashes = {"system": baseline}
    if odm_source is not None:
        sources["odm"] = odm_source
        companions.pop("odm")
        hashes["odm"] = odm_baseline
    updater, = (release / "samsung-imsd-p3im-twrp").glob("*-install-owner-signed.zip")
    packaging["DELIVERY"]["package"](
        output, release / (stem + "-display-twrp"), sources=sources,
        baseline=hashes, companions=companions, updater_archive=updater,
        label="ims-" + stem, preflight=True,
    )


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "samsung-imsd-p3im-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        package(release, source, output)
    else:
        raise ValueError(f"Unknown phase {phase}")
