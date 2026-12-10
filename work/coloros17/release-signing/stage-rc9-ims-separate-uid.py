"""Prepare offline Samsung IMS/ePDG APK candidates with independent Android UIDs."""

import argparse
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into, unpack_from
from zipfile import ZipFile


INPUTS = {
    "imsservice.apk": "73661d26d451bff690085020b50277a42b70e9a60b42fecd511276a82bfc3766",
    "EpdgService.apk": "9b4df44df56457b03fee6d6071e6b9cd779dbaa9b16cc5e9b95fbbf39d75bc53",
}
MANIFEST = "AndroidManifest.xml"
ANDROID = "http://schemas.android.com/apk/res/android"
NO_STRING = 0xFFFFFFFF
SHARED_UID_ATTRIBUTES = {"sharedUserId", "sharedUserLabel", "sharedUserMaxSdkVersion"}


def string_pool(chunk):
    count, _, flags, start, _ = unpack_from("<5I", chunk, 8)
    header = unpack_from("<H", chunk, 2)[0]
    result = []
    for index in range(count):
        pos = start + unpack_from("<I", chunk, header + 4 * index)[0]
        if flags & 0x100:
            pos += 2 if chunk[pos] & 0x80 else 1
            length = chunk[pos]
            pos += 1
            if length & 0x80:
                length = ((length & 0x7F) << 8) | chunk[pos]
                pos += 1
            result.append(chunk[pos:pos + length].decode("utf-8"))
        else:
            length = unpack_from("<H", chunk, pos)[0]
            pos += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | unpack_from("<H", chunk, pos)[0]
                pos += 2
            result.append(chunk[pos:pos + length * 2].decode("utf-16-le"))
    return result


def examine(data, remove_shared_uid=False):
    kind, start, total = unpack_from("<HHI", data)
    if (kind, start, total) != (3, 8, len(data)):
        raise ValueError("Unexpected Android binary XML root")
    output, strings, declared = bytearray(data[:start]), [], []
    offset = start
    removed = {}
    while offset < total:
        kind, header, size = unpack_from("<HHI", data, offset)
        if size < header or header < 8 or offset + size > total:
            raise ValueError("Invalid Android binary XML chunk")
        chunk = bytearray(data[offset:offset + size])
        offset += size
        if kind == 1:
            strings = string_pool(chunk)
        if kind == 0x102:
            name, attr_offset, width, count, ident, klass, style = unpack_from("<I6H", chunk, header + 4)
            begin = header + attr_offset
            end = begin + count * width
            if width != 20 or end > size:
                raise ValueError("Unexpected XML attribute layout")
            attributes, kept = {}, []
            for cursor in range(begin, end, width):
                attr = chunk[cursor:cursor + width]
                ns, key, raw = unpack_from("<III", attr)
                key = (strings[ns] if ns != NO_STRING else "", strings[key])
                value = strings[raw] if raw != NO_STRING else None
                if value is None:
                    value_type, value_data = unpack_from("<BI", attr, 15)
                    value = strings[value_data] if value_type == 3 else value_data
                attributes[key] = value
                if remove_shared_uid and strings[name] == "manifest" and key[0] == ANDROID and key[1] in SHARED_UID_ATTRIBUTES:
                    removed[key[1]] = value
                else:
                    kept.append(attr)
            declared.append((strings[name], attributes))
            if len(kept) != count:
                if ident or klass or style:
                    raise ValueError("Manifest uses special attribute indexes")
                chunk = chunk[:begin] + b"".join(kept) + chunk[end:]
                pack_into("<I", chunk, 4, len(chunk))
                pack_into("<H", chunk, header + 12, len(kept))
        output.extend(chunk)
    pack_into("<I", output, 4, len(output))
    if remove_shared_uid and removed.get("sharedUserId") != "android.uid.system":
        raise ValueError("Expected Samsung's original system shared UID")
    return bytes(output), declared, removed


def stage(inputs, output):
    output.mkdir(parents=True, exist_ok=True)
    report = {}
    for name, expected in INPUTS.items():
        source = inputs / name
        if sha256(source.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Unexpected donor APK: {source}")
        target = output / f"{source.stem}-separate-uid-unsigned.apk"
        with ZipFile(source) as original:
            manifest, original_nodes, removed = examine(original.read(MANIFEST), remove_shared_uid=True)
            _, rewritten_nodes, _ = examine(manifest)
            expected_nodes = [(tag, {k: v for k, v in attrs.items()
                               if tag != "manifest" or k not in {(ANDROID, n) for n in removed}})
                              for tag, attrs in original_nodes]
            if rewritten_nodes != expected_nodes:
                raise ValueError("Manifest changed outside the shared UID attributes")
            def old_signing_entry(path):
                path = path.upper()
                return path == "META-INF/MANIFEST.MF" or (
                    path.startswith("META-INF/") and path.endswith((".SF", ".RSA", ".DSA", ".EC")))
            payloads = [entry for entry in original.infolist() if not old_signing_entry(entry.filename)]
            with ZipFile(target, "x") as patched:
                for entry in payloads:
                    patched.writestr(copy(entry), manifest if entry.filename == MANIFEST else original.read(entry))
            with ZipFile(target) as patched:
                if patched.testzip() or any(
                    patched.read(entry.filename) != original.read(entry)
                    for entry in payloads if entry.filename != MANIFEST
                ):
                    raise ValueError("A non-manifest APK payload changed")
        report[name] = {
            "donor_sha256": expected,
            "candidate_sha256": sha256(target.read_bytes()).hexdigest(),
            "removed_manifest_attributes": removed,
            "requested_permissions": sorted({attrs[ANDROID, "name"] for tag, attrs in rewritten_nodes
                                             if tag.startswith("uses-permission") and (ANDROID, "name") in attrs}),
            "declared_libraries": [attrs[ANDROID, "name"] for tag, attrs in rewritten_nodes
                                   if tag == "uses-library" and (ANDROID, "name") in attrs],
            "apk_signed": False,
            "device_tested": False,
        }
    (output / "manifest-audit.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.inputs, args.output)
