"""Use RC9's subscription-scoped VoNR getter in Samsung IMS diagnostics."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCOUNTING = runpy.run_path(str(HERE / "stage-ims-network-accounting.py"))
PREVIOUS, IMSD, EPDG, SYSTEM = (ACCOUNTING[key] for key in ("PREVIOUS", "IMSD", "EPDG", "SYSTEM"))
SYSTEM_SHA = "1275b11692372afd236bc237b55e0cd8921b01674839cbf15ce386f396222901"
APK_SHA = "fbb82e8de39a3e00d93eb38ba4e75db7def436be3d870a822a44804aef4e51d7"
WRAPPER = Path("com/sec/internal/helper/os/TelephonyManagerWrapper.smali")
STEM = "vonr"


def edit(tree):
    path = tree / WRAPPER
    original = path.read_text()
    method, = re.finditer(r"(?ms)^\.method public semIsVoNrEnabled\(I\)Z\n.*?^\.end method$", original)
    old = "Landroid/telephony/TelephonyManager;->semIsVoNrEnabled()Z"
    end = "    .catch Ljava/lang/IllegalStateException; {:try_start_0 .. :try_end_0} :catch_0\n"
    if method[0].count(old) != 1 or method[0].count(end) != 1:
        raise ValueError("Unexpected Samsung VoNR wrapper")
    # MonsterROM's alias delegates to this getter on the already scoped manager.
    # Retain a nonfatal diagnostics fallback if the framework hides the query.
    updated = method[0].replace(old, old.replace("semIsVoNrEnabled", "isVoNrEnabled"))
    updated = updated.replace(end, end + end.replace("IllegalStateException", "SecurityException")
                              + end.replace("IllegalStateException", "NoSuchMethodError"))
    updated = updated.replace("IllegalStateException;->getMessage()", "Throwable;->getMessage()")
    path.write_text(original[:method.start()] + updated + original[method.end():])


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-vonr-") as directory:
        scratch = Path(directory)

        def replace(root):
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], APK_SHA, scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, edit),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {IMSD["IMS"]: apk}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=SYSTEM_SHA,
                        source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "network-accounting-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        PREVIOUS["package"](release, source, output, stem=STEM, baseline=SYSTEM_SHA)
    else:
        raise ValueError(f"Unknown phase {phase}")
