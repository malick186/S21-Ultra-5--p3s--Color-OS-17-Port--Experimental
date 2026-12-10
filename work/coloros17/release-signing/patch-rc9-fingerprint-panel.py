#!/usr/bin/env python3
"""Patch the two genuine RC9 fingerprint clients in services.jar classes.dex.

Use PATCHES and patch(class_path, text) for the existing classes. Use
build_additions(scratch, apktool) for the new smali classes in ADDITIONS, also
assembled into classes.dex. The helper uses the existing enforcing access to
the p3s touchscreen node and never changes fingerprint HAL results or tokens.
"""

from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
SDK = Path("/opt/codex-rom/p3s-codec-sdk")
PACKAGE = "com/android/server/biometrics/sensors/fingerprint/aidl"
ENROLL = f"{PACKAGE}/FingerprintEnrollClient.smali"
AUTH = f"{PACKAGE}/FingerprintAuthenticationClient.smali"
PANEL = f"L{PACKAGE}/P3sFingerprintPanel;"
ACQUIRE = "acquireP3sPanel()V"
STOP = "stopHalOperation()V"
ERROR = "onError(II)V"
DESTROY = "destroy()V"
CANCELLATION = "Landroid/hardware/biometrics/common/ICancellationSignal;"
PROPS = "Landroid/hardware/fingerprint/FingerprintSensorPropertiesInternal;"
SESSION = f"L{PACKAGE}/AidlSession;"
CONTEXT = "Landroid/hardware/biometrics/common/OperationContext;"
TOKEN = "Landroid/hardware/keymaster/HardwareAuthToken;"

ASSIGNMENTS = {
    ENROLL: {"doEnroll()V": 1, f"lambda$doEnroll$3({SESSION}{TOKEN}{CONTEXT})V": 1},
    AUTH: {"startHalOperation()V": 1, f"lambda$doAuthenticate$1({SESSION}{CONTEXT})V": 2},
}
SUPER = {
    ENROLL: "Lcom/android/server/biometrics/sensors/EnrollClient;",
    AUTH: "Lcom/android/server/biometrics/sensors/AuthenticationClient;",
}
PATCHES = {path: (*methods, STOP, ERROR, DESTROY, ACQUIRE) for path, methods in ASSIGNMENTS.items()}
ADDITIONS = tuple(f"{PACKAGE}/P3sFingerprintPanel{name}.smali"
                  for name in ("", "$Worker", "$ScreenEvents", "$Request"))


def keyguard_dispatch():
    return f"""    invoke-virtual {{p0}}, {SUPER[AUTH]}->isKeyguard()Z
    move-result v1

    if-eqz v1, :ordinary_panel

    invoke-static {{p0, v0}}, {PANEL}->acquireKeyguard(Ljava/lang/Object;Landroid/content/Context;)V
    goto :return_panel

    :ordinary_panel
"""


def edit_method(text, signature, edit):
    pattern = re.compile(rf"^\.method [^\n]* {re.escape(signature)}\n.*?^\.end method$", re.M | re.S)
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise ValueError(f"Expected one exact method {signature} in the RC9 client")
    match = matches[0]
    return text[:match.start()] + edit(match[0]) + text[match.end():]


def prepend_release(method):
    match = re.search(r"(?m)^    [a-z][a-z0-9/-]*(?: |$)", method)
    if match is None:
        raise ValueError("Expected executable fingerprint client body")
    invoke = f"    invoke-static/range {{p0 .. p0}}, {PANEL}->release(Ljava/lang/Object;)V\n\n"
    return method[:match.start()] + invoke + method[match.start():]


def after_cancellation_signal(method, target, count):
    assignment = re.compile(rf"(?m)^    iput-object [vp]\d+, p0, "
                            rf"{re.escape(target)}->mCancellationSignal:{re.escape(CANCELLATION)}$")
    invoke = f"    invoke-direct/range {{p0 .. p0}}, {target}->{ACQUIRE}"
    revised, replacements = assignment.subn(lambda match: f"{match[0]}\n\n{invoke}", method)
    if replacements != count:
        raise ValueError("The RC9 HAL cancellation signal assignments differ from the audited method")
    return revised


def patch(class_path: str, original_text: str) -> str:
    target = f"L{class_path.removesuffix('.smali')};"
    parent = SUPER[class_path]
    if (f".super {parent}\n" not in original_text or f".method public {DESTROY}" in original_text
            or ACQUIRE in original_text or PANEL in original_text):
        raise ValueError(f"Unexpected or previously modified RC9 fingerprint client: {class_path}")
    text = original_text
    for signature, count in ASSIGNMENTS[class_path].items():
        text = edit_method(text, signature, lambda current: after_cancellation_signal(current, target, count))
    for signature in (STOP, ERROR):
        text = edit_method(text, signature, prepend_release)
    return text.rstrip() + f"""

.method public {DESTROY}
    .registers 1

    invoke-static {{p0}}, {PANEL}->release(Ljava/lang/Object;)V

    invoke-super {{p0}}, {parent}->{DESTROY}

    return-void
.end method

.method private {ACQUIRE}
    .registers 3

    iget-object v0, p0, {target}->mCancellationSignal:{CANCELLATION}

    if-eqz v0, :return_panel

    const-string v0, "ro.boot.em.model"
    invoke-static {{v0}}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0

    const-string v1, "SM-G998B"
    invoke-virtual {{v1, v0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0

    if-eqz v0, :return_panel

    const-string v0, "ro.boot.hardware"
    invoke-static {{v0}}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0

    const-string v1, "exynos2100"
    invoke-virtual {{v1, v0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0

    if-eqz v0, :return_panel

    invoke-virtual {{p0}}, {target}->getSensorId()I
    move-result v0

    if-nez v0, :return_panel

    iget-object v0, p0, {target}->mSensorProps:{PROPS}

    if-eqz v0, :return_panel

    iget v0, v0, {PROPS}->sensorType:I
    const/4 v1, 0x2

    if-ne v0, v1, :return_panel

    invoke-virtual {{p0}}, {target}->getContext()Landroid/content/Context;
    move-result-object v0

{keyguard_dispatch() if class_path == AUTH else ''}    invoke-static {{p0, v0}}, {PANEL}->acquire(Ljava/lang/Object;Landroid/content/Context;)V

    :return_panel
    return-void
.end method
"""


def build_additions(scratch: Path, apktool: Path) -> dict[str, str]:
    work = Path(scratch) / "p3s-panel-helper"
    classes, dex, smali = (work / name for name in ("classes", "dex", "smali"))
    classes.mkdir(parents=True)
    dex.mkdir()
    sdk = SDK / "android.jar"
    subprocess.run(["javac", "--release", "8", "-classpath", sdk, "-d", classes,
                    HERE / "P3sFingerprintPanel.java"], check=True)
    subprocess.run([SDK / "d8", "--min-api", "31", "--lib", sdk, "--output", dex,
                    *sorted(classes.rglob("*.class"))], check=True)
    subprocess.run(["java", "-cp", apktool, "com.android.tools.smali.baksmali.Main", "disassemble",
                    "--jobs", "2", "-o", smali, dex / "classes.dex"], check=True)
    helpers = {path.relative_to(smali).as_posix(): path.read_text() for path in smali.rglob("*.smali")}
    if set(helpers) != set(ADDITIONS):
        raise ValueError(f"Unexpected output classes from fingerprint panel helper: {sorted(helpers)}")
    return helpers
