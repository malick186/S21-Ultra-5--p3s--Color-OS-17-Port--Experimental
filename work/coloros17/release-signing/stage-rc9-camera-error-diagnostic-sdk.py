#!/usr/bin/env python3
"""Expose RC9's original Camera2 device error code without changing recovery behavior."""

import argparse
from difflib import unified_diff
from itertools import islice
import json
from pathlib import Path
import runpy
import tempfile
from zipfile import ZipFile


TOOLS = runpy.run_path(str(Path(__file__).with_name("stage-rc9-camera-role-sdk.py")))
SOURCE_SHA = "0669ca617dbc0bc6e11c1c8933364f2de2bf8a8ffe7b42c1fb288c64b7d08d1d"
CLASS = Path("com/oplus/ocs/camera/producer/device/Camera2StateMachineImpl$1.smali")
METHOD = ".method public onError(Landroid/hardware/camera2/CameraDevice;I)V"
FRAMEWORK_CALLBACK = CLASS.with_name("Camera2Impl$2.smali")
OPEN_HANDLER = CLASS.with_name("Camera2StateMachineImpl$StateMachineHandler.smali")
PREVIEW_DEVICE = CLASS.with_name("Camera2Impl.smali")
HANDLER_METHOD = ".method public handleMessage(Landroid/os/Message;)V"
STOP_METHOD = ".method public stopPreview(Z)V"
DONOR_LOG = ("    invoke-static {v0, v1}, "
             "Lcom/oplus/ocs/camera/common/util/CameraUnitLog;->e(Ljava/lang/String;Ljava/lang/String;)V")
ANDROID_LOG = ("    invoke-static {v0, v1}, "
               "Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I")


def instrument(source):
    method_start = source.index(METHOD)
    method_end = source.index(".end method", method_start)
    method = source[method_start:method_end]
    if (method.count(DONOR_LOG) != 1 or ANDROID_LOG in method
            or 'const-string v2, "onError, ops, camera have some error, error code: "' not in method
            or "invoke-virtual {v1, p2}, Ljava/lang/StringBuilder;->append(I)" not in method
            or "invoke-direct {v3, p2, p1}, Lcom/oplus/ocs/camera/common/util/ErrorResult;" not in method):
        raise ValueError("The installed Camera2 error path differs")
    updated = method.replace(DONOR_LOG, ANDROID_LOG + "\n\n" + DONOR_LOG)
    return source[:method_start] + updated + source[method_end:]


def add_origin_log(source, method_header, marker, logging):
    method_start = source.index(method_header)
    method_end = source.index(".end method", method_start)
    method = source[method_start:method_end]
    if method.count(marker) != 1 or logging in method:
        raise ValueError(f"The installed {method_header} origin differs")
    updated = method.replace(marker, logging + "\n\n" + marker)
    return source[:method_start] + updated + source[method_end:]


def instrument_framework_error(source):
    marker = ("    .line 337\n"
              "    new-instance v0, Lcom/oplus/ocs/camera/producer/device/Camera2Impl$2$$ExternalSyntheticLambda1;")
    logging = """    invoke-static {p2}, Ljava/lang/Integer;->toString(I)Ljava/lang/String;

    move-result-object v0

    const-string v1, "P3SCameraFrameworkError"

    invoke-static {v1, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I"""
    return add_origin_log(source, METHOD, marker, logging)


def instrument_open_error(source):
    marker = ("    invoke-static {v12, v0, p1}, "
              "Lcom/oplus/ocs/camera/common/util/CameraUnitLog;->e(Ljava/lang/String;Ljava/lang/String;"
              "Ljava/lang/Throwable;)V\n\n    .line 395")
    # Four code units preserve the packed-switch payload alignment.
    logging = ("    invoke-static {v12, v0, p1}, "
               "Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I\n\n    nop")
    return add_origin_log(source, HANDLER_METHOD, marker, logging)


def instrument_stop_error(source):
    marker = ("    invoke-static {v1, v0, p1}, "
              "Lcom/oplus/ocs/camera/common/util/CameraUnitLog;->e(Ljava/lang/String;Ljava/lang/String;"
              "Ljava/lang/Throwable;)V\n\n    .line 3791")
    logging = ("    invoke-static {v1, v0, p1}, "
               "Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I")
    return add_origin_log(source, STOP_METHOD, marker, logging)


def stage(source, output, trace_origins=False):
    digest = TOOLS["digest"]
    dex_tool = TOOLS["dex_tool"]
    inventory = TOOLS["inventory"]
    if not output.is_dir() or digest(source.read_bytes()) != SOURCE_SHA:
        raise ValueError("Expected the exact installed RC9 preview-size SDK and an existing output directory")
    result = output / source.name
    receipt = output / ("camera2-error-origin-sdk-receipt.json" if trace_origins else
                        "camera2-error-log-sdk-receipt.json")
    if result.exists() or receipt.exists():
        raise FileExistsError("Choose unused Camera2 diagnostic output paths")

    with tempfile.TemporaryDirectory(prefix="rc9-camera2-error-log-") as directory:
        work = Path(directory)
        before, after = work / "before.dex", work / "after.dex"
        original, verified = work / "original", work / "verified"
        with ZipFile(source) as archive:
            before.write_bytes(archive.read("classes.dex"))
        if before.read_bytes()[:8] != b"dex\n039\0":
            raise ValueError("Unexpected source DEX format")

        dex_tool("baksmali", "disassemble", "--sequential-labels", "-j", "8", "-o", original, before)
        baseline = inventory(original)
        edits = {CLASS: instrument}
        if trace_origins:
            edits.update({
                FRAMEWORK_CALLBACK: instrument_framework_error,
                OPEN_HANDLER: instrument_open_error,
                PREVIEW_DEVICE: instrument_stop_error,
            })
        expected = {}
        for name, edit in edits.items():
            target = original / name
            expected[name] = edit(target.read_text())
            target.write_text(expected[name])
        dex_tool("smali", "assemble", "-j", "8", "-o", after, original)
        dex_tool("baksmali", "disassemble", "--sequential-labels", "-j", "8", "-o", verified, after)
        rebuilt = inventory(verified)
        changes = {name for name, checksum in baseline.items() if rebuilt.get(name) != checksum}
        if baseline.keys() != rebuilt.keys() or changes != expected.keys():
            raise ValueError(f"Unexpected CameraUnit class changes: {sorted(changes ^ expected.keys())[:5]}")
        for name, source_text in expected.items():
            actual = (verified / name).read_text()
            if actual != source_text:
                difference = unified_diff(source_text.splitlines(), actual.splitlines(), lineterm="")
                excerpt = "\n".join(islice(difference, 18))
                raise ValueError(f"The exact diagnostic insertion did not survive SDK reassembly: {name}\n{excerpt}")

        dex = after.read_bytes()
        if dex[:8] != b"dex\n039\0":
            raise ValueError("Reassembled DEX format differs")
        jar = work / source.name
        with ZipFile(source) as archive, ZipFile(jar, "x") as rebuilt_jar:
            rebuilt_jar.comment = archive.comment
            for item in archive.infolist():
                rebuilt_jar.writestr(item, dex if item.filename == "classes.dex" else archive.read(item))
        with ZipFile(source) as archive, ZipFile(jar) as rebuilt_jar:
            if archive.namelist() != rebuilt_jar.namelist() or rebuilt_jar.testzip() is not None:
                raise ValueError("The rebuilt SDK JAR is invalid")
            changed_members = {item for item in archive.namelist() if archive.read(item) != rebuilt_jar.read(item)}
            if changed_members != {"classes.dex"}:
                raise ValueError("Unexpected CameraUnit archive changes")
        result.write_bytes(jar.read_bytes())
        scope = {"only_changed_class": "L" + CLASS.with_suffix("").as_posix() + ";",
                 "only_changed_method": METHOD}
        if trace_origins:
            scope = {
                "only_changed_methods": {
                    "L" + name.with_suffix("").as_posix() + ";": method
                    for name, method in ((CLASS, METHOD), (FRAMEWORK_CALLBACK, METHOD),
                                         (OPEN_HANDLER, HANDLER_METHOD), (PREVIEW_DEVICE, STOP_METHOD))
                },
                "diagnostic_origins": ["framework_device_error", "sdk_open_exception", "sdk_stop_preview_exception"],
                "framework_error_log_tag": "P3SCameraFrameworkError",
            }
        receipt.write_text(json.dumps({
            "model": "SM-G998B",
            "source_sdk_sha256": SOURCE_SHA,
            "sdk_sha256": digest(result.read_bytes()),
            "dex_sha256": digest(dex),
            "classes_verified": len(baseline),
            **scope,
            "android_log_tag": "Camera2StateMachineImpl",
            "logs_original_camera2_device_error_code": True,
            "callbacks_changed": False,
            "camera_authentication_changed": False,
            "selinux_policy_changed": False,
            "handset_execution_verified": False,
        }, indent=2) + "\n")
        print(receipt.read_text(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trace-origins", action="store_true")
    stage(**vars(parser.parse_args()))
