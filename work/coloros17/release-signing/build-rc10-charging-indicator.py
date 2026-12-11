#!/usr/bin/env python3
"""Build the charging UI metadata repair without changing charger controls."""

import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
SMS = runpy.run_path(str(HERE / "build-rc10-sms-startup.py"))
SOURCE = "3f5ddfc86cd75f3a8972aa67af29662ed833c8655913c19c453c77e558ae7f2b"
TELEPHONY = "080fca0ce06bfb8c30182fc8ba2a689849d674b276218e826eea66a1592b338c"
JAR_HASH = "84dc408e61046b3a866dd11cd3bc88a5f69683d75536b370a41f5e987cf44582"
JAR_PATH = Path("system/framework/oplus-services.jar")
BATTERY = "Lcom/android/server/OplusBatteryService;"
EXTENSION = "Lcom/android/server/BatteryServiceExtImpl;"
HELPER = BATTERY + "->normalizeUiNotifyCode(II)I"


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError("Expected exactly one audited charging broadcast pattern")
    return source.replace(before, after)


def patch_service(text):
    for method in ("sendAdditionalIntentLocked", "sendUiBatteryIntentLocked"):
        start = text.index(f".method private {method}()V")
        end = text.index(".end method", start)
        before = (
            '    const-string/jumbo v1, "notifycode"\n\n'
            f"    iget v2, p0, {BATTERY}->mBatteryNotifyCode:I\n\n"
        )
        after = before + (
            f"    iget v3, p0, {BATTERY}->mBatteryStatus:I\n\n"
            f"    invoke-static {{v2, v3}}, {HELPER}\n\n"
            "    move-result v2\n\n"
        )
        text = text[:start] + replace_once(text[start:end], before, after) + text[end:]
    return text + """
.method public static normalizeUiNotifyCode(II)I
    .registers 3

    const/4 v0, -0x1
    if-ne p0, v0, :keep

    const/4 v0, 0x2
    if-ne p1, v0, :keep

    const/4 p0, 0x0

    :keep
    return p0
.end method
"""


def patch_extension(text):
    start = text.index(".method public appendExtraToBatteryStatusChangedIntend(")
    end = text.index(".end method", start)
    method = replace_once(text[start:end], "    .registers 4", "    .registers 6")
    before = (
        '    const-string/jumbo v0, "notifycode"\n\n'
        f"    iget v1, p0, {EXTENSION}->mBatteryNotifyCode:I\n\n"
    )
    after = before + (
        '    const-string v2, "status"\n\n'
        "    const/4 v3, 0x1\n\n"
        "    invoke-virtual {p1, v2, v3}, Landroid/content/Intent;->getIntExtra(Ljava/lang/String;I)I\n\n"
        "    move-result v2\n\n"
        f"    invoke-static {{v1, v2}}, {HELPER}\n\n"
        "    move-result v1\n\n"
    )
    return text[:start] + replace_once(method, before, after) + text[end:]


def build(source, jar, updater, output):
    stage = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    inventory = runpy.run_path(str(HERE / "stage-rc9-default-call-completion.py"))["class_inventory"]
    if stage["digest"](jar) != JAR_HASH:
        raise ValueError("Unexpected Oplus framework JAR source")
    output.mkdir(exist_ok=False)
    patched = output / JAR_PATH.name
    java = SMS["JAVA"]
    disassemble = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    assemble = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    edits = {Path(BATTERY[1:-1] + ".smali"): patch_service,
             Path(EXTENSION[1:-1] + ".smali"): patch_extension}
    seen = set()

    def canonical(path):
        text = dex["class_text"](path)
        method = dex["METHOD"]
        declarations = method.sub("", text)
        declarations = "\n".join(line for line in declarations.splitlines()
                                 if line.strip() and line not in ("# direct methods", "# virtual methods"))
        return declarations + "\n" + "\n".join(sorted(method.findall(text)))

    with tempfile.TemporaryDirectory(prefix="rc10-charge-ui-") as folder, ZipFile(jar) as baseline, ZipFile(patched, "x") as result:
        result.comment = baseline.comment
        for member in baseline.infolist():
            payload = baseline.read(member)
            if dex["DEX_NAME"].fullmatch(member.filename) and (b"sendUiBatteryIntentLocked" in payload
                    or b"appendExtraToBatteryStatusChangedIntend" in payload):
                tmp = Path(folder) / member.filename
                tmp.mkdir()
                raw, rebuilt = tmp / "input.dex", tmp / "output.dex"
                tree, check = tmp / "decoded", tmp / "check"
                raw.write_bytes(payload)
                subprocess.run([*disassemble, "-o", tree, raw], check=True)
                selected = {path for path in edits if (tree / path).is_file()}
                if selected:
                    before = inventory(tree, canonical)
                    for relative in selected:
                        path = tree / relative
                        path.write_text(edits[relative](path.read_text()))
                    expected = inventory(tree, canonical)
                    if {key for key in before if before[key] != expected[key]} != selected:
                        raise ValueError("Unrelated DEX class changed")
                    subprocess.run([*assemble, "-o", rebuilt, tree], check=True)
                    blob = rebuilt.read_bytes()
                    dex["verify_dex"](blob)
                    if payload[:8] != blob[:8]:
                        raise ValueError("DEX version changed")
                    subprocess.run([*disassemble, "-o", check, rebuilt], check=True)
                    reviewed = inventory(check, canonical)
                    if reviewed != expected:
                        differences = sorted(str(key) for key in reviewed.keys() | expected.keys()
                                             if reviewed.get(key) != expected.get(key))
                        raise ValueError(f"DEX round-trip validation differed in {differences[:12]}")
                    payload = blob
                    seen.update(selected)
            result.writestr(copy.copy(member), payload)
    if seen != set(edits):
        raise ValueError("Missing required battery broadcast classes")
    with ZipFile(patched) as result:
        if result.testzip():
            raise ValueError("Invalid charging framework archive")

    def replacements(root):
        if stage["digest"](root / JAR_PATH) != JAR_HASH:
            raise ValueError("System image does not contain the audited charging framework")
        sidecar_path = JAR_PATH.with_suffix(".jar.fsv_meta")
        if not (root / sidecar_path).is_file():
            raise ValueError("Missing installed fs-verity metadata")
        data = patched.read_bytes()
        return {JAR_PATH: data, sidecar_path: stage["verity_metadata"](data)}

    stage["stage"](source, None, output / "system.img", prepare_replacements=replacements,
                   source_sha256=SOURCE, source_telephony_sha256=TELEPHONY)
    mali = runpy.run_path(str(HERE / "build-rc10-mali-import.py"))
    companions = {name: digest for name, digest in mali["COMPANIONS"].items() if name != "system"}
    companions["odm"] = SMS["ODM"]
    companions["vendor"] = "8b13b03b5b41f5e08e61c5f3e1d75112bcf59edc2b183101b11b399c68472f99"
    delivery = runpy.run_path(str(HERE / "rc9-native-hardware/package.py"))
    delivery["package"](output, output / "twrp", sources={"system": source},
                        baseline={"system": SOURCE}, companions=companions, updater_archive=updater,
                        label="rc10-charging-indicator", preflight=True)
    (output / "charging-indicator-receipt.json").write_text(json.dumps({
        "system_sha256": stage["digest"](output / "system.img"),
        "jar_sha256": stage["digest"](patched),
        "changed_classes": sorted(map(str, seen)),
    }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "jar", "updater", "output"):
        parser.add_argument(name, type=Path)
    build(**vars(parser.parse_args()))
