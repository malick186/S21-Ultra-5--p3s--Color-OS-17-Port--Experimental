#!/usr/bin/env python3
"""Build the RC10 SMS checkpoint trace or the destination fallback repair."""
import argparse
import copy
from hashlib import sha256
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
BASE_SYSTEM = "e3c6a1bc89cc0561aed51b4c41ad2c81a57bebf81109dafdeaa5c9d4a613dad2"
BASE_JAR = "080fca0ce06bfb8c30182fc8ba2a689849d674b276218e826eea66a1592b338c"
TELEPHONY = Path("com/android/internal/telephony")
DESTINATION_HOOK = TELEPHONY / "IOplusSMSDispatcher.smali"
CHECKPOINTS = {
    TELEPHONY / "SMSDispatcher.smali": [
        ("sendSmsByCarrierApp(Z", None, "carrier_lookup", ("v0", "v1")),
        ("sendSubmitPdu([", None, "submit_pdu", ("v0", "v1")),
        ("sendRawPdu([", None, "raw_pdu", ("v0", "v1")),
        ("sendRawPdu([", ":cond_95", "raw_checks_passed", ("v8", "v9")),
        ("sendRawPdu([", ":cond_c3", "destination_and_quota_passed", ("v8", "v9")),
        ("checkDestination(", None, "check_destination", ("v0", "v1")),
    ],
    TELEPHONY / "gsm/GsmSMSDispatcher.smali": [
        ("sendSms(", None, "gsm_dispatch", ("v0", "v1")),
        ("sendSms(", ":cond_a9", "gsm_transport_available", ("v0", "v1")),
    ],
    TELEPHONY / "ImsSmsDispatcher.smali": [
        ("sendSms(", None, "ims_dispatch", ("v0", "v1")),
    ],
    TELEPHONY / "SMSDispatcher$SmsTracker.smali": [
        ("onFailed(", None, None, ("v0", "v1")),
    ],
}


def insert(text, signature, anchor, marker, registers):
    method_re = re.compile(r"^\.method [^\n]* " + re.escape(signature) + r".*?^\.end method",
                           re.MULTILINE | re.DOTALL)
    matches = list(method_re.finditer(text))
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one method beginning {signature}")
    match = matches[0]
    method = match.group()
    anchor = f"    {anchor}\n" if anchor else re.search(r"^    \.registers \d+\n", method, re.MULTILINE).group()
    if method.count(anchor) != 1:
        raise ValueError(f"Audit checkpoint {marker} was not found exactly once")
    tag, message = registers
    # These registers are unused at the audited insertion points.
    if marker is None:
        message_code = (f"    invoke-static {{p2}}, Ljava/lang/String;->valueOf(I)Ljava/lang/String;\n"
                        f"    move-result-object {message}\n")
        log_tag = "P3sSmsError"
    else:
        message_code = f'    const-string {message}, "{marker}"\n'
        log_tag = "P3sSmsPath"
    diagnostic = (f'\n    const-string {tag}, "{log_tag}"\n' + message_code
                  + f"    invoke-static {{{tag}, {message}}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I\n")
    return text[:match.start()] + method.replace(anchor, anchor + diagnostic) + text[match.end():]


def trace_destination_exception(text):
    start = text.index(".method public blacklist sendRawPdu([")
    end = text.index(".end method", start)
    method = text[start:end]
    label = "    :cond_95\n"
    after = "    :cond_f5\n"
    if method.count(label) != 1 or method.count(after) != 1:
        raise ValueError("SMS destination control flow changed")
    method = method.replace(label, label + "    :p3s_try_destination_start\n")
    method = method.replace(after, "    :p3s_try_destination_end\n"
                            "    .catchall {:p3s_try_destination_start .. :p3s_try_destination_end} :p3s_catch_destination\n"
                            + after)
    handler = """
    :p3s_catch_destination
    move-exception v10

    invoke-virtual {v10}, Ljava/lang/Throwable;->getClass()Ljava/lang/Class;
    move-result-object v8
    invoke-virtual {v8}, Ljava/lang/Class;->getName()Ljava/lang/String;
    move-result-object v8
    const-string v9, "P3sSmsException"
    invoke-static {v9, v8}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I
    invoke-virtual {v10}, Ljava/lang/Throwable;->getStackTrace()[Ljava/lang/StackTraceElement;
    move-result-object v8
    array-length v9, v8
    if-eqz v9, :p3s_rethrow_destination
    const/4 v9, 0x0
    aget-object v8, v8, v9
    invoke-virtual {v8}, Ljava/lang/StackTraceElement;->toString()Ljava/lang/String;
    move-result-object v8
    const-string v9, "P3sSmsException"
    invoke-static {v9, v8}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    :p3s_rethrow_destination
    throw v10
"""
    return text[:start] + method + handler + text[end:]


def repair_destination_fallback(text):
    before = (".method public blacklist repairSmsNumber(Ljava/lang/String;)Ljava/lang/String;\n"
              "    .registers 2\n\n    const/4 p0, 0x0\n\n    return-object p0\n.end method")
    after = (".method public blacklist repairSmsNumber(Ljava/lang/String;)Ljava/lang/String;\n"
             "    .registers 2\n\n    return-object p1\n.end method")
    if text.count(before) != 1:
        raise ValueError("The vendor destination fallback differs from the audited implementation")
    return text.replace(before, after)


def build(source, jar, updater, output, delta_source=None, delta_hash=None, repair=False):
    sms = runpy.run_path(str(HERE / "build-rc10-sms-startup.py"))
    stage = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    inventory = runpy.run_path(str(HERE / "stage-rc9-default-call-completion.py"))["class_inventory"]
    if stage["digest"](jar) != BASE_JAR:
        raise ValueError("Wrong live telephony baseline")
    output.mkdir(exist_ok=False)
    patched = output / jar.name
    java = sms["JAVA"]
    disassemble = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "4"]
    assemble = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "4"]
    with tempfile.TemporaryDirectory(prefix="rc10-sms-trace-") as folder, ZipFile(jar) as original:
        tmp = Path(folder)
        entry, = [name for name in original.namelist()
                  if dex["DEX_NAME"].fullmatch(name) and b"sendText: message upgrade request failed." in original.read(name)]
        raw, rebuilt = tmp / "input.dex", tmp / "output.dex"
        decoded, check = tmp / "decoded", tmp / "check"
        raw.write_bytes(original.read(entry))
        subprocess.run([*disassemble, "-o", decoded, raw], check=True)
        normal = dex["class_text"]
        before = inventory(decoded, normal)
        if repair:
            changed = {DESTINATION_HOOK}
            fallback = decoded / DESTINATION_HOOK
            fallback.write_text(repair_destination_fallback(fallback.read_text()))
        else:
            changed = set(CHECKPOINTS)
            for path, locations in CHECKPOINTS.items():
                file = decoded / path
                text = file.read_text()
                for location in locations:
                    text = insert(text, *location)
                if path.name == "SMSDispatcher.smali":
                    text = trace_destination_exception(text)
                file.write_text(text)
        expected = inventory(decoded, normal)
        if before.keys() != expected.keys() or {path for path in before if before[path] != expected[path]} != changed:
            raise ValueError("Unexpected changed classes")
        subprocess.run([*assemble, "-o", rebuilt, decoded], check=True)
        payload = rebuilt.read_bytes()
        dex["verify_dex"](payload)
        if payload[:8] != raw.read_bytes()[:8]:
            raise ValueError("DEX version changed")
        subprocess.run([*disassemble, "-o", check, rebuilt], check=True)
        if inventory(check, normal) != expected:
            raise ValueError("DEX round trip differed from intended changes")
        with ZipFile(patched, "x") as result:
            result.comment = original.comment
            for item in original.infolist():
                result.writestr(copy.copy(item), payload if item.filename == entry else original.read(item))
    with ZipFile(patched) as result:
        if result.testzip():
            raise ValueError("Invalid patched JAR")
    stage["stage"](source, patched, output / "system.img", source_sha256=BASE_SYSTEM,
                   source_telephony_sha256=BASE_JAR, expected_jar=stage["digest"](patched),
                   expected_verity=sha256(stage["verity_metadata"](patched.read_bytes())).hexdigest())
    mali = runpy.run_path(str(HERE / "build-rc10-mali-import.py"))
    companions = {name: digest for name, digest in mali["COMPANIONS"].items() if name != "system"}
    companions["odm"] = sms["ODM"]
    companions["vendor"] = "8b13b03b5b41f5e08e61c5f3e1d75112bcf59edc2b183101b11b399c68472f99"
    delivery = runpy.run_path(str(HERE / "rc9-native-hardware/package.py"))
    delivery["package"](output, output / "twrp", sources={"system": delta_source or source},
                        baseline={"system": delta_hash or BASE_SYSTEM},
                        companions=companions, updater_archive=updater,
                        label="rc10-sms-destination" if repair else "rc10-sms-trace", preflight=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "jar", "updater", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--delta-source", type=Path)
    parser.add_argument("--delta-hash")
    parser.add_argument("--repair", action="store_true")
    build(**vars(parser.parse_args()))
