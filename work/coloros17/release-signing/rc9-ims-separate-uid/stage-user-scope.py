"""Request the existing IMS permission and scope ePDG reset receivers to its own user."""

import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path
from struct import pack, pack_into, unpack_from
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
STAGING = runpy.run_path(str(HERE / "stage-service-start.py"))
AXML = runpy.run_path(str(HERE.parent / "stage-rc9-ims-separate-uid.py"))
SYSTEM = STAGING["SYSTEM"]
TOOLS = SYSTEM["TOOLS"]
SDK = Path("/opt/codex-rom/p3s-codec-sdk")
SIGNER = Path("/opt/codex-rom/p3s-rc9-ims-signing")
PERMISSION = "com.sec.imsservice.PERMISSION"
MANIFEST = AXML["MANIFEST"]
NAME = (AXML["ANDROID"], "name")
BASE = {"system": "6ea781735cf9ccc9db70b109b5b9a6a140eac745302f3ceecf7eb557b515a5a1"}
FIRST_BUILD = {"system": "f02c14417e2ba606795c71dab78de7817a7cfe59eab7b946787170efafae645f"}
ODM = "dcd52c8f4ec100959792671f8e85358aa3e086a191c59bcdd04d9a2cccacdca4"
APKS = {
    "imsservice": ("imsservice-separate-uid-offline.apk", "84dee0e04873ee187dc6c17a40575dcf7bab8c4fabbb7ad2350e5740ded00cf9"),
    "EpdgService": ("EpdgService-lifecycle-offline.apk", "72873a6843dd56c09c9c33c13db3077bb84c32649f6c73ac9ad3bff500b21ef8"),
}


def append_permission_string(manifest, value):
    cursor = 8
    while cursor < len(manifest):
        kind, header, size = unpack_from("<HHI", manifest, cursor)
        chunk = manifest[cursor:cursor + size]
        if kind == 1:
            strings = AXML["string_pool"](chunk)
            if value in strings:
                return manifest
            count, styles, flags, start, styles_start = unpack_from("<5I", chunk, 8)
            if (header, styles, styles_start, start) != (28, 0, 0, 28 + count * 4):
                raise ValueError("Expected the simple permission manifest string pool")
            if not value.isascii() or len(value) >= 128:
                raise ValueError("Expected a short ASCII permission name")
            if flags & 0x100:
                encoded = bytes([len(value)] * 2) + value.encode("ascii") + b"\0"
            else:
                encoded = pack("<H", len(value)) + value.encode("utf-16-le") + b"\0\0"
            updated = bytearray(chunk[:start] + pack("<I", size - start) + chunk[start:] + encoded)
            updated.extend(b"\0" * (-len(updated) % 4))
            pack_into("<I", updated, 4, len(updated))
            pack_into("<4I", updated, 8, count + 1, styles, flags & ~1, start + 4)
            if AXML["string_pool"](updated) != strings + [value]:
                raise ValueError("Manifest string pool changed unexpectedly")
            result = bytearray(manifest[:cursor] + updated + manifest[cursor + size:])
            pack_into("<I", result, 4, len(result))
            return bytes(result)
        cursor += size
    raise ValueError("Expected a manifest string pool")


def request_permission(manifest, permission=PERMISSION, locally_declared=True):
    _, nodes, _ = AXML["examine"](manifest)
    declaration = [attrs for tag, attrs in nodes if tag == "permission" and attrs.get(NAME) == permission]
    if len(declaration) != int(locally_declared) or any(tag.startswith("uses-permission") and attrs.get(NAME) == permission
                                    for tag, attrs in nodes):
        raise ValueError("Unexpected permission declaration or an existing request")
    manifest = append_permission_string(manifest, permission)

    cursor, element = 8, 0
    while cursor < len(manifest):
        kind, header, size = unpack_from("<HHI", manifest, cursor)
        chunk = manifest[cursor:cursor + size]
        if kind == 1:
            strings = AXML["string_pool"](chunk)
        if kind == 0x102:
            tag, attrs = nodes[element]
            if tag == "uses-permission" and attrs.keys() == {NAME} and isinstance(attrs[NAME], str):
                attr_start, width, count = unpack_from("<HHH", chunk, header + 8)
                data_offset = header + attr_start
                tail = cursor + size
                if (width, count) != (20, 1) or unpack_from("<H", manifest, tail)[0] != 0x103:
                    raise ValueError("Unexpected permission template layout")
                ending_size = unpack_from("<I", manifest, tail + 4)[0]
                raw = unpack_from("<I", chunk, data_offset + 8)[0]
                value_type, value = unpack_from("<BI", chunk, data_offset + 15)
                if value_type != 3 or strings[value] != attrs[NAME]:
                    raise ValueError("Permission template does not use a string value")
                index = strings.index(permission)
                extra = bytearray(chunk)
                if raw != AXML["NO_STRING"]:
                    pack_into("<I", extra, data_offset + 8, index)
                pack_into("<I", extra, data_offset + 16, index)
                result = bytearray(manifest[:cursor] + extra + manifest[tail:tail + ending_size] + manifest[cursor:])
                pack_into("<I", result, 4, len(result))
                expected = nodes[:element] + [(tag, {NAME: permission})] + nodes[element:]
                if AXML["examine"](result)[1] != expected:
                    raise ValueError("Binary XML changed outside the IMS permission request")
                return bytes(result)
            element += 1
        cursor += size
    raise ValueError("Found no simple uses-permission template")


def smali(command, *args):
    subprocess.run(["java", "-cp", TOOLS / "apktool.jar", f"com.android.tools.smali.{command}.Main", *args],
                   check=True)


def scope_receivers(dex, scratch):
    source = scratch / "original.dex"
    source.write_bytes(dex)
    tree = scratch / "smali"
    smali("baksmali", "disassemble", source, "-o", tree)
    path = tree / "com/sec/epdg/x.smali"
    code = path.read_text()
    original = re.search(r"(?ms)^\.method protected x\(\)V\n.*?^\.end method$", code)
    if original is None:
        raise ValueError("Missing ePDG reset receiver method")
    method = original.group()
    all_users = "    sget-object v4, Landroid/os/UserHandle;->ALL:Landroid/os/UserHandle;"
    if (method.count(all_users) != 1 or method.count("->registerReceiverAsUser(") != 2
            or "move-object v8, v4" not in method):
        raise ValueError("The two receivers do not share the expected UserHandle")
    user = "    invoke-static {}, Landroid/os/Process;->myUserHandle()Landroid/os/UserHandle;\n\n    move-result-object v4"
    expected = code[:original.start()] + method.replace(all_users, user) + code[original.end():]
    path.write_text(expected)
    changed = scratch / "patched.dex"
    smali("smali", "assemble", "--api", "29", tree, "-o", changed)
    check = scratch / "verify"
    smali("baksmali", "disassemble", changed, "-o", check)
    before = sorted(file.relative_to(tree) for file in tree.rglob("*.smali"))
    after = sorted(file.relative_to(check) for file in check.rglob("*.smali"))
    if before != after or any((tree / item).read_bytes() != (check / item).read_bytes() for item in before):
        raise ValueError("ePDG DEX did not round-trip to the intended receiver-only change")
    return changed.read_bytes()


def certificate(apk):
    report = subprocess.run([SDK / "apksigner", "verify", "--print-certs", apk], check=True,
                            text=True, capture_output=True).stdout
    cert, = re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", report)
    return cert


def patch_apk(app, original, expected, scratch, rewrite_dex=None, permission=PERMISSION):
    if SYSTEM["digest"](original) != expected:
        raise ValueError(f"Installed baseline mismatch for {app}")
    output = scratch / "signed.apk"
    unsigned = scratch / "unsigned.apk"
    aligned = scratch / "aligned.apk"
    target = MANIFEST if app == "imsservice" and rewrite_dex is None else "classes.dex"
    with ZipFile(original) as before, ZipFile(unsigned, "x") as after:
        if before.namelist().count(target) != 1:
            raise ValueError("Expected one APK payload to patch")
        raw = before.read(target)
        if target == MANIFEST:
            patched = request_permission(raw, permission, locally_declared=permission == PERMISSION)
        else:
            patched = (rewrite_dex or scope_receivers)(raw, scratch)
        names = [info for info in before.infolist() if not (info.filename.upper().startswith("META-INF/")
                 and info.filename.upper().endswith((".MF", ".SF", ".RSA", ".DSA", ".EC")))]
        for info in names:
            after.writestr(info, patched if info.filename == target else before.read(info))
    subprocess.run([TOOLS / "zipalign", "-f", "-p", "4", unsigned, aligned], check=True)
    subprocess.run([SDK / "apksigner", "sign", "--key", SIGNER / "package.pk8", "--cert", SIGNER / "package.crt",
                    "--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
                    "--v3-signing-enabled", "true", "--v4-signing-enabled", "false", "--out", output, aligned], check=True)
    subprocess.run([TOOLS / "zipalign", "-c", "-p", "4", output], check=True)
    if certificate(original) != certificate(output):
        raise ValueError("APK signer changed")
    with ZipFile(original) as before, ZipFile(output) as final:
        if sorted(item.filename for item in names) != sorted(final.namelist()) or final.testzip() or any(
            final.read(item.filename) != (patched if item.filename == target else before.read(item.filename))
            for item in names
        ):
            raise ValueError("Signed APK contents changed outside its intended payload")
    if app == "imsservice":
        dump = subprocess.run([SDK / "aapt2", "dump", "permissions", output], check=True,
                              text=True, capture_output=True).stdout
        if (f"uses-permission: name='{PERMISSION}'" not in dump
                or f"uses-permission: name='{permission}'" not in dump):
            raise ValueError("Android APK tooling did not parse the IMS request")
    print(f"{app} signer preserved, APK SHA-256 {SYSTEM['digest'](output)}", flush=True)
    return output.read_bytes()


def stage(release, fresh_manifest=False):
    source = release / "epdg-service-start-images/system.img"
    stem = "user-scope-rescan" if fresh_manifest else "user-scope"
    output = release / (stem + "-images")
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p3s-ims-user-scope-") as folder:
        payloads = {}
        for app, (filename, digest) in APKS.items():
            scratch = Path(folder) / app
            scratch.mkdir()
            payloads[app] = patch_apk(app, release / "additive-routing/apks" / filename, digest, scratch)

        def replace(root):
            result = {}
            for app, (_, digest) in APKS.items():
                path = Path("system/priv-app") / app / f"{app}.apk"
                if SYSTEM["digest"](root / path) != digest:
                    raise ValueError(f"Unexpected {app} payload in System")
                result[path] = payloads[app]
            return result

        rename = (Path("system/priv-app/imsservice"), Path("system/priv-app/imsservice-rc9")) if fresh_manifest else None
        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STAGING["STARTUP"]["BASE"]["TELEPHONY"],
                        rename=rename)
    if fresh_manifest:
        installed = release / "user-scope-images/system.img"
        STAGING["package"](release, {"system": installed}, output, FIRST_BUILD,
                           "user-scope-rescan-followup", odm_companion=ODM)
    STAGING["package"](release, {"system": source}, output, BASE, stem, odm_companion=ODM)


if __name__ == "__main__":
    stage(Path(sys.argv[1]), fresh_manifest=sys.argv[2:] == ["--rescan"])
