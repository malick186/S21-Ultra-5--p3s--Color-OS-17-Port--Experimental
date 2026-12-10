"""Normalize only ColorOS Settings' displayed fingerprint progress on the SM-G998B."""

from __future__ import annotations


CLASS_PATH = "com/android/server/biometrics/sensors/EnrollClient.smali"
CLIENT = "Lcom/android/server/biometrics/sensors/EnrollClient;"
FINGERPRINT_CLIENT = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintEnrollClient;"
LISTENER = "Lcom/android/server/biometrics/sensors/ClientMonitorCallbackConverter;"
IDENTIFIER = "Landroid/hardware/biometrics/BiometricAuthenticator$Identifier;"
RESULT = f"onEnrollResult({IDENTIFIER}I)V"
DISPATCH = f"rc9DispatchEnrollmentProgress({LISTENER}{IDENTIFIER}I)V"
BASELINE = "mRc9SettingsFingerprintInitialRemaining:I"
LAST_FRAME = "mRc9SettingsFingerprintLastFrame:I"

PATCHES = {CLASS_PATH: (RESULT, DISPATCH)}
FIELDS = {CLASS_PATH: (BASELINE, LAST_FRAME)}

# Settings derives total from the first callback when the donor HAL total is unavailable.
# Starting at 35 implies 36 frames, within its 21 inner and 18 outer path bounds.
INITIAL_UI_REMAINING = 35

HELPER = f""".method private {DISPATCH}
    .registers 11

    if-lez p3, :dispatch

    instance-of v0, p0, {FINGERPRINT_CLIENT}

    if-eqz v0, :dispatch

    const-string v0, "com.android.settings"

    invoke-virtual {{p0}}, {CLIENT}->getOwnerString()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {{v0, v1}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :dispatch

    const-string v0, "ro.boot.em.model"

    invoke-static {{v0}}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    const-string v1, "SM-G998B"

    invoke-virtual {{v1, v0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :dispatch

    const-string v0, "ro.boot.hardware"

    invoke-static {{v0}}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    const-string v1, "exynos2100"

    invoke-virtual {{v1, v0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :dispatch

    iget v0, p0, {CLIENT}->{BASELINE}

    if-nez v0, :scale

    iput p3, p0, {CLIENT}->{BASELINE}

    const/16 v2, {INITIAL_UI_REMAINING:#x}

    goto :publish

    :scale
    if-gt p3, v0, :done

    # ceil(35 * rawRemaining / initialRemaining), using long arithmetic.
    int-to-long v3, p3

    const-wide/16 v5, {INITIAL_UI_REMAINING:#x}

    mul-long/2addr v3, v5

    int-to-long v5, v0

    add-long/2addr v3, v5

    const-wide/16 v1, 0x1

    sub-long/2addr v3, v1

    div-long/2addr v3, v5

    long-to-int v2, v3

    iget v0, p0, {CLIENT}->{LAST_FRAME}

    if-ge v2, v0, :done

    :publish
    iput v2, p0, {CLIENT}->{LAST_FRAME}

    move p3, v2

    :dispatch
    invoke-virtual {{p1, p2, p3}}, {LISTENER}->{RESULT}

    :done
    return-void
.end method
"""


def replace_once(text: str, before: str, after: str) -> str:
    if text.count(before) != 1:
        raise ValueError(f"Expected one audited enrollment instruction or marker: {before}")
    return text.replace(before, after)


def patch(class_path: str, original_text: str) -> str:
    if class_path != CLASS_PATH or not original_text.startswith(f".class public abstract {CLIENT}\n"):
        raise ValueError("Expected the audited Android EnrollClient class")
    if any(name in original_text for name in (BASELINE, LAST_FRAME, DISPATCH)):
        raise ValueError("The Settings enrollment progress change is already present")

    start = original_text.index(f".method public {RESULT}\n")
    end = original_text.index(".end method\n", start)
    on_result = original_text[start:end]
    if not all(
        guard in on_result
        for guard in (
            "if-nez p2, :cond_",
            "->addBiometricForUser(",
            "->onClientFinished(",
        )
    ):
        raise ValueError("The audited raw completion and storage handling differs")

    on_result = replace_once(
        on_result,
        f"    invoke-virtual {{v2, p1, p2}}, {LISTENER}->{RESULT}",
        f"    invoke-direct {{p0, v2, p1, p2}}, {CLIENT}->{DISPATCH}",
    )
    updated = original_text[:start] + on_result + original_text[end:]
    updated = replace_once(
        updated,
        "\n# direct methods\n",
        f"\n.field private {BASELINE}\n\n.field private {LAST_FRAME}\n\n# direct methods\n",
    )
    return replace_once(updated, "\n# virtual methods\n", f"\n{HELPER}\n\n# virtual methods\n")
