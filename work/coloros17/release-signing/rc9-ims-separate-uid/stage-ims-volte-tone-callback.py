"""Keep unavailable local DTMF tones from interrupting Samsung's event delivery."""

import re
import runpy
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-volte-active-callback.py"))
BRIDGE, IMSD, EPDG, SYSTEM = (PREVIOUS[k] for k in ("BRIDGE", "IMSD", "EPDG", "SYSTEM"))
STEM = "volte-tone-callback"
SYSTEM_SHA = "c7cc80f89c1c0f40c5313a9c94cc836fe094715eb59c62c70896a53f76472430"
ODM_SHA = PREVIOUS["ODM_SHA"]
APK_SHA = "ed8b58281023cba8e9adb7de028f244200faf5304a070511c88a67d4baa8bf17"
MEDIA = Path("com/sec/internal/ims/core/handler/secims/ResipMediaHandler.smali")


def edit(tree):
    path = tree / MEDIA
    original = path.read_text()
    method, = re.finditer(
        r"(?ms)^\.method public initToneGenerator\(\)V\n.*?^\.end method$", original
    )
    code = method[0]
    constructor = "    invoke-direct {v0, v1, v2}, Landroid/media/ToneGenerator;-><init>(II)V\n"
    end = "    :cond_0\n    return-void\n.end method"
    if code.count(constructor) != 1 or code.count(end) != 1 or ".catch" in code:
        raise ValueError("Unexpected Samsung tone initializer")
    if "ToneGenerator was not initialized" not in original:
        raise ValueError("Tone playback must handle an absent generator")
    guarded = code.replace(
        constructor,
        "    :try_start_0\n" + constructor
        + "    :try_end_0\n"
        + "    .catch Ljava/lang/RuntimeException; {:try_start_0 .. :try_end_0} :catch_0\n",
    )
    guarded = guarded.replace(end, """    :cond_0
    return-void

    :catch_0
    move-exception v0

    iget-object v1, p0, Lcom/sec/internal/ims/core/handler/BaseHandler;->LOG_TAG:Ljava/lang/String;

    const-string v2, "Local IMS tone unavailable"

    invoke-static {v1, v2}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return-void
.end method""")
    path.write_text(original[:method.start()] + guarded + original[method.end():])


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-rc9-ims-tone-") as directory:
        scratch = Path(directory)

        def replace(root):
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], APK_SHA, scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, edit),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {IMSD["IMS"]: apk}

        SYSTEM["stage"](
            source, None, output / "system.img", prepare_replacements=replace,
            source_sha256=SYSTEM_SHA,
            source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"],
        )


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "volte-active-callback-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        BRIDGE["PREVIOUS"]["package"](
            release, source, output, stem=STEM, baseline=SYSTEM_SHA, odm_baseline=ODM_SHA,
        )
    else:
        raise ValueError(f"Unknown phase {phase}")
