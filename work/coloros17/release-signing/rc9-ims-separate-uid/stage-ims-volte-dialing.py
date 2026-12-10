"""Forward outgoing IMS callbacks once RC9's framework listener is attached."""

import re
import runpy
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-exynos-bridge-final.py"))
BRIDGE, IMSD, EPDG, SYSTEM = (
    PREVIOUS[name] for name in ("BRIDGE", "IMSD", "EPDG", "SYSTEM")
)
STEM = "volte-dialing"
SYSTEM_SHA = "4a5684d44edeb9ce13ba47b9ad9d699eddd5cb32eeafc35bd6fd94b019739360"
ODM_SHA = "dca6f5ccc80d413cabf327ecc1c7286b4a989a52b72714058cf0ed958036ea40"
APK_SHA = "e961a99b2e953e032a0392fb6103d87d773a7a2f7fc89f7e8f5afc44f4036d71"
SESSION = "Lcom/sec/internal/imsphone/ImsCallSessionImpl;"
SESSION_CLASS = Path(SESSION[1:-1] + ".smali")
FRAMEWORK_LISTENER = "Landroid/telephony/ims/aidl/IImsCallSessionListener;"


def edit(tree):
    path = tree / SESSION_CLASS
    original = path.read_text()
    method, = re.finditer(
        r"(?ms)^\.method public start\(Ljava/lang/String;Landroid/telephony/ims/ImsCallProfile;\)V\n.*?^\.end method$",
        original,
    )
    code = method[0]
    original_entry = (
        "    .line 301\n"
        f"    iget-object v0, p0, {SESSION}->mSession:Lcom/sec/ims/volte2/IImsCallSession;\n"
    )
    if code.count(original_entry) != 1 or "notifyReadyToHandleImsCallbacks()" in code:
        raise ValueError("Unexpected outgoing session start")
    code = re.sub(r":cond_([0-9a-f]+)\b", lambda match: f":cond_{int(match[1], 16) + 1:x}", code)
    readiness = (
        f"    iget-object v0, p0, {SESSION}->mSession:Lcom/sec/ims/volte2/IImsCallSession;\n\n"
        "    if-eqz v0, :cond_0\n\n"
        f"    iget-object v0, p0, {SESSION}->mListener:{FRAMEWORK_LISTENER}\n\n"
        "    if-eqz v0, :cond_0\n\n"
        f"    invoke-virtual {{p0}}, {SESSION}->notifyReadyToHandleImsCallbacks()V\n\n"
    )
    updated = code.replace(original_entry, readiness + original_entry.replace(".line 301\n", ".line 301\n    :cond_0\n"))
    path.write_text(original[:method.start()] + updated + original[method.end():])


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-rc9-volte-dialing-") as directory:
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
    source = release / "exynos-bridge-final-images" / "system.img"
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
