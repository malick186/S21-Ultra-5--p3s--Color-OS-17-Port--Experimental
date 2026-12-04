#!/usr/bin/env python3
"""Build an offline Exynos incoming-call bridge without modifying TeleService.apk."""

import argparse
import copy
import difflib
import hashlib
import itertools
import json
import re
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path


FRAMEWORK_SHA256 = "33b57c1750189a76a58ed00563fa5fa7bfe7860187055754fc32ad32b7db89dc"
TELEPHONY_SHA256 = "a97fc736e22c99be82fbfb454613ebbf6bf2e8343c8b0107a16db41d5d50143c"
TELESERVICE_SHA256 = "9cf2ae48a5cb926af6ee6b5f2b864eea5a9e42f624f54d8503aeea11ecadb68b"
PHONE = Path("com/android/internal/telephony/Phone.smali")
REGISTRANT_APIS = ("com/android/internal/telephony/Registrant", "com/android/internal/telephony/RegistrantList")
DEX_NAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex\Z")
METHOD = re.compile(r"^\.method[^\n]*\n.*?^\.end method", flags=re.M | re.S)
NOTIFIER_FIELD = ".field private blacklist mRc9ExynosIncomingNotifier:Ljava/lang/Object;"
VOICE_GATE = """    .line 3936
    :cond_3c
    new-instance v0, Landroid/os/AsyncResult;
"""
CALL_BRIDGE = """    .line 3936
    :cond_3c
    invoke-direct {p0}, Lcom/android/internal/telephony/Phone;->ensureRc9ExynosIncomingNotifier()V

    new-instance v0, Landroid/os/AsyncResult;
"""
BRIDGE = """

# The platform Phone owns this notifier because Registrant keeps a weak Handler reference.
.method private blacklist ensureRc9ExynosIncomingNotifier()V
    .registers 7

    iget-object v0, p0, Lcom/android/internal/telephony/Phone;->mRc9ExynosIncomingNotifier:Ljava/lang/Object;
    if-nez v0, :done

    const-string v0, "ro.boot.hardware"
    invoke-static {v0}, Landroid/os/SystemProperties;->get(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "exynos2100"
    invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-eqz v0, :done

    invoke-virtual {p0}, Lcom/android/internal/telephony/Phone;->getLooper()Landroid/os/Looper;
    move-result-object v0
    invoke-static {}, Landroid/os/Looper;->myLooper()Landroid/os/Looper;
    move-result-object v1
    if-ne v0, v1, :done

    :try_start
    iget-object v0, p0, Lcom/android/internal/telephony/Phone;->mContext:Landroid/content/Context;
    invoke-virtual {v0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    const-string v2, "com.android.phone"
    invoke-virtual {v2, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v1
    if-eqz v1, :done

    invoke-virtual {v0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    iget-object v1, p0, Lcom/android/internal/telephony/Phone;->mNewRingingConnectionRegistrants:Lcom/android/internal/telephony/RegistrantList;
    const/4 v2, 0x0
    const-string v3, "e4.c0"
    invoke-static {v3, v2, v0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v3
    invoke-virtual {v1}, Lcom/android/internal/telephony/RegistrantList;->size()I
    move-result v4

    :next_registrant
    if-ge v2, v4, :register
    invoke-virtual {v1, v2}, Lcom/android/internal/telephony/RegistrantList;->get(I)Ljava/lang/Object;
    move-result-object v5
    check-cast v5, Lcom/android/internal/telephony/Registrant;
    invoke-virtual {v5}, Lcom/android/internal/telephony/Registrant;->getHandler()Landroid/os/Handler;
    move-result-object v5
    invoke-virtual {v3, v5}, Ljava/lang/Class;->isInstance(Ljava/lang/Object;)Z
    move-result v5
    if-nez v5, :done
    add-int/lit8 v2, v2, 0x1
    goto :next_registrant

    :register
    const/4 v1, 0x0
    const-string v2, "e4.d0"
    invoke-static {v2, v1, v0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v0
    const-class v1, Lcom/android/internal/telephony/Phone;
    filled-new-array {v1}, [Ljava/lang/Class;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/Class;->getConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;
    move-result-object v0
    filled-new-array {p0}, [Ljava/lang/Object;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    iput-object v0, p0, Lcom/android/internal/telephony/Phone;->mRc9ExynosIncomingNotifier:Ljava/lang/Object;
    iget-object v1, p0, Lcom/android/internal/telephony/Phone;->mLogTag:Ljava/lang/String;
    const-string v2, "RC9 Exynos PSTN notifier registered"
    invoke-static {v1, v2}, Lcom/android/telephony/Rlog;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end
    .catch Ljava/lang/ReflectiveOperationException; {:try_start .. :try_end} :failed
    .catch Ljava/lang/LinkageError; {:try_start .. :try_end} :failed
    .catch Ljava/lang/RuntimeException; {:try_start .. :try_end} :failed
    goto :done

    :failed
    move-exception v0
    iget-object v1, p0, Lcom/android/internal/telephony/Phone;->mLogTag:Ljava/lang/String;
    const-string v2, "RC9 Exynos PSTN notifier registration failed"
    invoke-static {v1, v2, v0}, Lcom/android/telephony/Rlog;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :done
    return-void
.end method
"""


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify_dex(payload):
    if len(payload) < 112 or not payload.startswith(b"dex\n"):
        raise ValueError("Invalid DEX header")
    if struct.unpack_from("<I", payload, 32)[0] != len(payload):
        raise ValueError("DEX header size differs from the payload size")
    if payload[12:32] != hashlib.sha1(payload[32:]).digest():
        raise ValueError("Invalid DEX SHA-1 signature")
    if struct.unpack_from("<I", payload, 8)[0] != zlib.adler32(payload[12:]):
        raise ValueError("Invalid DEX Adler-32 checksum")


def normalize_labels(text):
    label = re.compile(r"(?<![\w]):[a-z][a-z_0-9]*\b", re.ASCII)
    aliases = {}
    instructions = []
    previous_label = None
    for line in text.splitlines():
        if not line.strip():
            continue
        match = label.fullmatch(line.strip())
        if match and previous_label:
            aliases[match[0]] = previous_label
            continue
        previous_label = match[0] if match else None
        instructions.append(re.sub(r"^(\s*const-string)/jumbo\b", r"\1", line.rstrip()))

    labels = {}
    return label.sub(
        lambda match: labels.setdefault(aliases.get(match[0], match[0]), f":label_{len(labels)}"),
        "\n".join(instructions),
    )


def methods(text):
    return {
        method.splitlines()[0]: normalize_labels(method)
        for method in METHOD.findall(text)
    }


def class_text(path):
    # Reassembly can omit trailing static DEX values that match the field defaults.
    defaults = {
        "Z": "false", "B": "0x0t", "S": "0x0s", "C": r"'\u0000'",
        "I": "0x0", "J": "0x0L", "F": "0.0f", "D": "0.0",
    }

    def normalize_initializer(match):
        declaration, descriptor, value = match.groups()
        default = "null" if descriptor.startswith(("L", "[")) else defaults.get(descriptor)
        return declaration if value == default else match[0]

    text = re.sub(
        r"(?m)^(\.field [^\n]*\bstatic\b[^\n]*:([^\s:]+)) = ([^\n]+)$",
        normalize_initializer,
        path.read_text(encoding="utf-8"),
    )
    return METHOD.sub(lambda match: normalize_labels(match[0]), text)


def class_digests(directory):
    return {
        path.relative_to(directory): hashlib.sha256(class_text(path).encode("utf-8")).hexdigest()
        for path in directory.rglob("*.smali")
        if path.relative_to(directory) != PHONE
    }


def verify_bridge_references(directory):
    for class_name in REGISTRANT_APIS:
        references = set(re.findall(rf"L{re.escape(class_name)};->(\S+)", BRIDGE))
        declaration_file = directory / f"{class_name}.smali"
        declarations = {
            header.rsplit(maxsplit=1)[-1]
            for header in methods(declaration_file.read_text(encoding="utf-8"))
        }
        missing = references - declarations
        if not references or missing:
            raise ValueError(f"Unresolved telephony bridge references in {class_name}: {sorted(missing)}")


def patch_phone(path):
    text = path.read_text(encoding="utf-8")
    if text.count(VOICE_GATE) != 1 or text.count("# instance fields\n") != 1:
        raise ValueError("The audited Phone voice gate or field section differs")
    text = text.replace(VOICE_GATE, CALL_BRIDGE)
    text = text.replace(
        "# instance fields\n",
        f"# instance fields\n{NOTIFIER_FIELD}\n\n",
    )
    path.write_text(text + BRIDGE, encoding="utf-8")
    return methods(text + BRIDGE)


def verify_phone(path, expected):
    text = path.read_text(encoding="utf-8")
    if text.splitlines().count(NOTIFIER_FIELD) != 1:
        fields = [line for line in text.splitlines() if line.startswith(".field") and "mRc9ExynosIncomingNotifier" in line]
        raise ValueError(f"Assembled Phone has an unexpected notifier ownership field: {fields}")
    actual = methods(text)
    if actual == expected:
        return
    changed = sorted(name for name in actual.keys() | expected.keys() if actual.get(name) != expected.get(name))
    for name in changed:
        if name in actual and name in expected:
            diff = difflib.unified_diff(expected[name].splitlines(), actual[name].splitlines())
            print("\n".join(itertools.islice(diff, 40)))
    raise ValueError(f"Phone methods changed on round-trip: {changed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--framework-jar", required=True, type=Path)
    parser.add_argument("--telephony-jar", required=True, type=Path)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--apktool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    inputs = {
        args.framework_jar: FRAMEWORK_SHA256,
        args.telephony_jar: TELEPHONY_SHA256,
        args.apk: TELESERVICE_SHA256,
    }
    for path, expected in inputs.items():
        if sha256(path) != expected:
            parser.error(f"{path.name} does not match its audited RC9 SHA-256")
    if args.output.exists() or args.output.suffix != ".jar":
        parser.error("--output must point to a new JAR file")

    java = ["java", "-cp", str(args.apktool.resolve())]
    baksmali = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    # This exact input uses DEX 039, which the assembler emits at API 29.
    smali = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    with zipfile.ZipFile(args.telephony_jar) as archive, tempfile.TemporaryDirectory(prefix="rc9-classpath-pstn-") as temp:
        work = Path(temp)
        original = work / "original.dex"
        rebuilt = work / "rebuilt.dex"
        source = work / "source"
        roundtrip = work / "roundtrip"
        dex_files = [name for name in archive.namelist() if DEX_NAME.fullmatch(name)]
        candidates = [name for name in dex_files if b"notifyNewRingingConnection: phoneId=" in archive.read(name)]
        if len(candidates) != 1:
            raise ValueError("Expected a single Phone DEX in the original JAR")
        dex_name = candidates[0]
        original_payload = archive.read(dex_name)
        verify_dex(original_payload)
        original.write_bytes(original_payload)
        subprocess.run([*baksmali, "-o", source, original], check=True)
        verify_bridge_references(source)
        expected_phone = patch_phone(source / PHONE)
        unchanged = class_digests(source)
        subprocess.run([*smali, "-o", rebuilt, source], check=True)
        patched_payload = rebuilt.read_bytes()
        verify_dex(patched_payload)
        if patched_payload[:8] != original_payload[:8]:
            raise ValueError("Assembled DEX format version differs from the original")
        subprocess.run([*baksmali, "-o", roundtrip, rebuilt], check=True)
        verify_phone(roundtrip / PHONE, expected_phone)
        actual_classes = class_digests(roundtrip)
        if actual_classes != unchanged:
            changes = sorted(name for name in actual_classes.keys() | unchanged.keys()
                             if actual_classes.get(name) != unchanged.get(name))
            for name in changes[:3]:
                a = source / name
                b = roundtrip / name
                if a.is_file() and b.is_file():
                    diff = difflib.unified_diff(
                        class_text(a).splitlines(),
                        class_text(b).splitlines(),
                        str(name) + " original", str(name) + " rebuilt",
                    )
                    print("\n".join(itertools.islice(diff, 20)))
            raise ValueError(f"{len(changes)} untargeted DEX classes changed during assembly: {changes[:5]}")
        for path, expected in inputs.items():
            if sha256(path) != expected:
                raise ValueError(f"{path.name} changed during the build")
        with zipfile.ZipFile(args.output, "x") as patched:
            patched.comment = archive.comment
            for member in archive.infolist():
                patched.writestr(copy.copy(member), patched_payload if member.filename == dex_name else archive.read(member))
        with zipfile.ZipFile(args.output) as patched:
            if patched.testzip() or patched.namelist() != archive.namelist():
                raise ValueError("Assembled JAR failed ZIP validation")
            for name in patched.namelist():
                expected = patched_payload if name == dex_name else archive.read(name)
                if patched.read(name) != expected:
                    raise ValueError(f"Assembled JAR entry differs: {name}")

    print(json.dumps({
        "changed_entry": dex_name,
        "unchanged_dex_classes": len(unchanged),
        "original_telephony_jar_sha256": TELEPHONY_SHA256,
        "original_framework_jar_sha256": FRAMEWORK_SHA256,
        "unchanged_teleservice_apk_sha256": TELESERVICE_SHA256,
        "registrant_method_descriptors_verified": True,
        "patched_jar_sha256": sha256(args.output),
        "output": str(args.output.resolve()),
    }, indent=2))


if __name__ == "__main__":
    main()
