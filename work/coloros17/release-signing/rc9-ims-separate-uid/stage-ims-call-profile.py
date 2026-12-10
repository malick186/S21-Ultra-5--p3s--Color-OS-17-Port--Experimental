"""Preserve Samsung IMS string-array extras using RC9's existing Bundle."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-call-control.py"))
IMSD, EPDG, SYSTEM = (PREVIOUS[name] for name in ("IMSD", "EPDG", "SYSTEM"))
SYSTEM_SHA = "2a61755946ab4f2164d21f145f715e34a8881b2f5d0c5b0f332b51c9b08ad22b"
APK_SHA = "289835d760720b48460053c3f9e37a3c54db9fa92b382647bf9fc8d79c20b5e4"
STEM = "call-profile"
SESSION = Path("com/sec/internal/imsphone/ImsCallSessionImpl.smali")
MMTEL = SESSION.with_name("MmTelFeatureImpl.smali")
PROFILE = "Landroid/telephony/ims/ImsCallProfile;"
OWNER = "Lcom/p3s/ims/CallProfileCompat;"
HELPER_PATH = Path(OWNER[1:-1] + ".smali")
OLD = f"{PROFILE}->setCallExtraStringArray(Ljava/lang/String;[Ljava/lang/String;)V"
METHOD = f"setProfileStringArray({PROFILE}Ljava/lang/String;[Ljava/lang/String;)V"
HELPER = f""".class public final {OWNER}
.super Ljava/lang/Object;

.method public static {METHOD}
    .registers 4

    invoke-virtual {{p0}}, {PROFILE}->getCallExtras()Landroid/os/Bundle;
    move-result-object v0
    if-eqz v0, :done

    invoke-virtual {{v0, p1, p2}}, Landroid/os/Bundle;->putStringArray(Ljava/lang/String;[Ljava/lang/String;)V

    :done
    return-void
.end method
"""


def canonical_helper(scratch):
    source = scratch / "helper-source" / HELPER_PATH
    source.parent.mkdir(parents=True)
    source.write_text(HELPER)
    dex = scratch / "helper.dex"
    decoded = scratch / "helper-decoded"
    smali = EPDG["APKS"]["smali"]
    smali("smali", "assemble", "--api", "29", scratch / "helper-source", "-o", dex)
    smali("baksmali", "disassemble", "--sequential-labels", dex, "-o", decoded)
    return (decoded / HELPER_PATH).read_bytes()


def edit(tree, helper):
    references = {path.relative_to(tree) for path in tree.rglob("*.smali") if OLD in path.read_text()}
    if references != {SESSION, MMTEL}:
        raise ValueError(f"Unexpected string-array setter callers: {references}")
    pattern = r"invoke-virtual (\{[vp]\d+, [vp]\d+, [vp]\d+\}), " + re.escape(OLD)
    for name in (SESSION, MMTEL):
        path = tree / name
        original = path.read_text()
        updated, count = re.subn(pattern, rf"invoke-static \1, {OWNER}->{METHOD}", original)
        if count != 2 or OLD in updated or METHOD in original:
            raise ValueError(f"Unexpected IMS setter bytecode in {name}")
        path.write_text(updated)
    destination = tree / HELPER_PATH
    with destination.open("xb") as output:
        output.write(helper)


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-call-profile-") as directory:
        scratch = Path(directory)
        helper = canonical_helper(scratch)

        def replace(root):
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], APK_SHA, scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, lambda tree: edit(tree, helper)),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {IMSD["IMS"]: apk}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=SYSTEM_SHA,
                        source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "call-control-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        PREVIOUS["package"](release, source, output, stem=STEM, baseline=SYSTEM_SHA)
    else:
        raise ValueError(f"Unknown phase {phase}")
