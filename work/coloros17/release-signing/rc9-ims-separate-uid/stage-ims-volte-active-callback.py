"""Keep Samsung's native event dispatcher alive when an Android handler throws."""

import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-volte-dialing.py"))
BRIDGE, IMSD, EPDG, SYSTEM = (PREVIOUS[k] for k in ("BRIDGE", "IMSD", "EPDG", "SYSTEM"))
STEM = "volte-active-callback"
SYSTEM_SHA = "04ce8ee3e15f78f9107d2218fb196ff2d43d2cce8799b934dd74dd70b5a2446b"
ODM_SHA = PREVIOUS["ODM_SHA"]
APK_SHA = "9e3fcb62fc6421df92382629aa487d4744e7080ab9f04d4bcc0fd60b0c638dcc"
STACK = "Lcom/sec/internal/ims/core/handler/secims/StackIF;"
STACK_CLASS = Path(STACK[1:-1] + ".smali")
ORIGINAL = ".method private static declared-synchronized processMessage([BI)V\n"
DELEGATE = "processNativeMessageLocked([BI)V"
WRAPPER = f""".method private static processMessage([BI)V
    .registers 5

    :try_start_0
    invoke-static {{p0, p1}}, {STACK}->{DELEGATE}
    :try_end_0
    .catch Ljava/lang/RuntimeException; {{:try_start_0 .. :try_end_0}} :catch_0
    .catch Ljava/lang/LinkageError; {{:try_start_0 .. :try_end_0}} :catch_0

    return-void

    :catch_0
    move-exception v0

    invoke-virtual {{v0}}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v1

    invoke-virtual {{v1}}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v1

    const-string v2, "RC9 IMS native callback exception"

    invoke-static {{v2, v1}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    invoke-virtual {{v0}}, Ljava/lang/Throwable;->getStackTrace()[Ljava/lang/StackTraceElement;

    move-result-object v0

    array-length v1, v0

    if-eqz v1, :cond_0

    const/4 v1, 0x0

    aget-object v0, v0, v1

    invoke-virtual {{v0}}, Ljava/lang/StackTraceElement;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {{v2, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    :cond_0
    return-void
.end method

"""


def edit(tree):
    path = tree / STACK_CLASS
    original = path.read_text()
    if original.count(ORIGINAL) != 1 or DELEGATE in original:
        raise ValueError("Unexpected native callback implementation")
    path.write_text(original.replace(ORIGINAL, WRAPPER + ORIGINAL.replace("processMessage([BI)V", DELEGATE)))


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-rc9-ims-callback-") as directory:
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
    source = release / "volte-dialing-images" / "system.img"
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
