#!/usr/bin/env python3
"""Assemble and verify the Exynos PSTN notifier repair for the RC9 TeleService DEX."""

import argparse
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


APK_SHA256 = "9cf2ae48a5cb926af6ee6b5f2b864eea5a9e42f624f54d8503aeea11ecadb68b"
REGISTRY_CLASS = Path("e4/s0.smali")
ORIGINAL = """    :cond_15c
    return-void

    :cond_15d
    :goto_15d
    invoke-virtual {v4}, Landroid/telephony/TelephonyManager;->getActiveModemCount()I
"""
PATCHED = """    :cond_15c
    const-string v1, "ro.boot.hardware"

    const-string v2, ""

    invoke-static {v1, v2}, Landroid/os/SystemProperties;->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    const-string v2, "exynos2100"

    invoke-virtual {v2, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-nez v1, :cond_15d

    return-void

    :cond_15d
    :goto_15d
    invoke-virtual {v4}, Landroid/telephony/TelephonyManager;->getActiveModemCount()I
"""


def verify_dex(data):
    if data[:4] != b"dex\n" or len(data) < 112:
        raise ValueError("Invalid DEX header")
    if struct.unpack_from("<I", data, 32)[0] != len(data):
        raise ValueError("DEX header file size differs from the payload size")
    if data[12:32] != hashlib.sha1(data[32:]).digest():
        raise ValueError("Invalid DEX SHA-1 header signature")
    if struct.unpack_from("<I", data, 8)[0] != zlib.adler32(data[12:]):
        raise ValueError("Invalid DEX Adler-32 checksum")


def normalize_labels(smali):
    # Code offsets in baksmali label names move after adding instructions.
    def normalize_method(method):
        labels = {}
        return re.sub(
            r":(?:cond|goto|try_start|try_end|catch|catchall|pswitch|sswitch|array)_[0-9a-f]+\b",
            lambda match: labels.setdefault(match[0], f":label_{len(labels)}"),
            method[0],
        )

    return re.sub(r"(?ms)^\.method [^\n]*\n.*?^\.end method$", normalize_method, smali)


def class_digests(directory):
    return {
        path.relative_to(directory): hashlib.sha256(class_text(path).encode("utf-8")).digest()
        for path in directory.rglob("*.smali")
        if path.relative_to(directory) != REGISTRY_CLASS
    }


def class_text(path):
    # Smali omits trailing explicit default values in DEX static_values arrays.
    defaults = {
        "Z": "false", "B": "0x0t", "S": "0x0s", "C": r"'\u0000'",
        "I": "0x0", "J": "0x0L", "F": "0.0f", "D": "0.0",
    }

    def normalize_initializer(field):
        declaration, descriptor, value = field.groups()
        default = "null" if descriptor.startswith(("L", "[")) else defaults.get(descriptor)
        return declaration if value == default else field[0]

    return re.sub(
        r"(?m)^(\.field [^\n]*\bstatic\b[^\n]*:([^\s:]+)) = ([^\n]+)$",
        normalize_initializer,
        path.read_text(encoding="utf-8"),
    )


def smali_diff(expected, actual):
    diff = difflib.unified_diff(expected.splitlines(), actual.splitlines(), "expected", "rebuilt", lineterm="")
    return "\n".join(itertools.islice(diff, 60))


def apk_sha256(path):
    with path.open("rb") as apk:
        return hashlib.file_digest(apk, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path, help="Original signed RC9 TeleService.apk")
    parser.add_argument("--apktool", required=True, type=Path, help="APKTool JAR containing smali and baksmali")
    parser.add_argument("--output", required=True, type=Path, help="New standalone .dex output path")
    args = parser.parse_args()
    if args.output.suffix != ".dex" or args.output.exists():
        parser.error("--output must be a new .dex file")
    if apk_sha256(args.apk) != APK_SHA256:
        parser.error("TeleService APK SHA-256 differs from the exact RC9 input")

    java = ["java", "-cp", str(args.apktool.resolve())]
    baksmali = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    smali = java + ["com.android.tools.smali.smali.Main", "assemble", "--jobs", "4"]
    with tempfile.TemporaryDirectory(prefix="rc9-exynos-pstn-") as scratch:
        scratch = Path(scratch)
        original_dex = scratch / "original.dex"
        patched_dex = scratch / "patched.dex"
        source = scratch / "source"
        roundtrip = scratch / "roundtrip"
        with zipfile.ZipFile(args.apk) as archive:
            original = archive.read("classes.dex")
        verify_dex(original)
        original_dex.write_bytes(original)
        subprocess.run([*baksmali, "-o", source, original_dex], check=True)
        registry = source / REGISTRY_CLASS
        registry_text = registry.read_text(encoding="utf-8")
        if registry_text.count(ORIGINAL) != 1:
            raise ValueError("Expected exactly one original modem notifier allocation branch")
        patched_registry = registry_text.replace(ORIGINAL, PATCHED)
        registry.write_text(patched_registry, encoding="utf-8")

        subprocess.run([*smali, "-o", patched_dex, source], check=True)
        patched = patched_dex.read_bytes()
        verify_dex(patched)
        subprocess.run([*baksmali, "-o", roundtrip, patched_dex], check=True)
        rebuilt = (roundtrip / REGISTRY_CLASS).read_text(encoding="utf-8")
        expected = normalize_labels(patched_registry)
        actual = normalize_labels(rebuilt)
        if actual != expected:
            excerpt = smali_diff(expected, actual)
            raise ValueError(f"Rebuilt registry differs from the intended Exynos branch patch\n{excerpt}")
        original_classes = class_digests(source)
        rebuilt_classes = class_digests(roundtrip)
        if original_classes.keys() != rebuilt_classes.keys():
            raise ValueError("DEX class inventory changed during reassembly")
        for path, digest in original_classes.items():
            if rebuilt_classes[path] != digest:
                excerpt = smali_diff(class_text(source / path), class_text(roundtrip / path))
                raise ValueError(f"Untargeted DEX class {path} changed during reassembly\n{excerpt}")

    if apk_sha256(args.apk) != APK_SHA256:
        raise ValueError("Source TeleService APK changed during the build")
    with args.output.open("xb") as output:
        output.write(patched)
    print(json.dumps({
        "target": "e4/s0.q()V",
        "original_apk_sha256": APK_SHA256,
        "original_dex_sha256": hashlib.sha256(original).hexdigest(),
        "patched_dex_sha256": hashlib.sha256(patched).hexdigest(),
        "unchanged_classes": len(original_classes),
        "dex_header_checksums": "verified",
        "apk_emitted": False,
        "output": str(args.output.resolve()),
    }, indent=2))


if __name__ == "__main__":
    main()
