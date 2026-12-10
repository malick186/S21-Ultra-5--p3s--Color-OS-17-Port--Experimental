"""Finish the Exynos audio bridge and keep optional Samsung diagnostics nonfatal."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
UID = runpy.run_path(str(HERE / "stage-ims-exynos-bridge-uid.py"))
BRIDGE, IMSD, SYSTEM = (UID[name] for name in ("BRIDGE", "IMSD", "SYSTEM"))
EPDG = BRIDGE["PREVIOUS"]["EPDG"]
STEM = "exynos-bridge-final"
MOBILE_CARE = Path("com/sec/internal/ims/servicemodules/volte2/MobileCareController.smali")
CSC = "Lcom/samsung/android/feature/SemCscFeature;"


def edit(tree):
    path = tree / MOBILE_CARE
    original = path.read_text()
    method, = re.finditer(r"(?ms)^\.method private getQualityStatisticsValid\(\)Z\n.*?^\.end method$", original)
    code = method[0]
    first = f"    invoke-static {{}}, {CSC}->getInstance(){CSC}\n"
    last = "    move-result p0\n\n    return p0\n.end method"
    if (code.count(first) != 1 or code.count(last) != 1 or ".catch" in code
            or "CscFeature_Common_SupportHuxDeviceQualityStatistics" not in code):
        raise ValueError("Unexpected Samsung quality statistics feature check")
    guarded = code.replace(first, "    :try_start_csc\n" + first)
    guarded = guarded.replace(last, """    move-result p0
    :try_end_csc
    .catch Ljava/lang/NoClassDefFoundError; {:try_start_csc .. :try_end_csc} :missing_csc

    return p0

    :missing_csc
    move-exception v0
    const/4 p0, 0x0
    return p0
.end method""")
    path.write_text(original[:method.start()] + guarded + original[method.end():])


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-exynos-bridge-final-") as directory:
        scratch = Path(directory)

        def replace(root):
            daemon = BRIDGE["DAEMON"]
            patched = UID["patch_uid"]((root / daemon).read_bytes())
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], BRIDGE["APK_SHA"], scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, edit),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {daemon: patched, IMSD["IMS"]: apk}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=UID["SYSTEM_SHA"],
                        source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "exynos-bridge-peer-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        BRIDGE["PREVIOUS"]["package"](release, source, output, stem=STEM, baseline=UID["SYSTEM_SHA"],
                                      odm_baseline=UID["ODM_SHA"])
    else:
        raise ValueError(f"Unknown phase {phase}")
