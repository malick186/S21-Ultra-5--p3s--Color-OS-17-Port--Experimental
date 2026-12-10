#!/usr/bin/env python3
"""Publish measured RC9 signal bars when the donor OEM levels are unset."""

import argparse
import copy
import difflib
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
SOURCE_SYSTEM = "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1"
SOURCE_JAR = "d4f31f7bf59cf22915ee90c91caf74885cd0ea83f20ac37d4f08d2adb3316fa8"
NOTIFIER = Path("com/android/internal/telephony/DefaultPhoneNotifier.smali")
METHOD = ".method public blacklist notifySignalStrength(Lcom/android/internal/telephony/Phone;)V"
PUBLISH = "Landroid/telephony/TelephonyRegistryManager;->notifySignalStrengthChanged(IILandroid/telephony/SignalStrength;)V"
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"
FALLBACK = """    if-eqz p1, :rc9_publish

    invoke-virtual {p1}, Landroid/telephony/SignalStrength;->getOEMLevel_0()I
    move-result v2
    if-nez v2, :rc9_publish

    invoke-virtual {p1}, Landroid/telephony/SignalStrength;->getOEMLevel_1()I
    move-result v2
    if-nez v2, :rc9_publish

    invoke-virtual {p1}, Landroid/telephony/SignalStrength;->getLevel()I
    move-result v2
    if-lez v2, :rc9_publish

    new-instance v3, Landroid/telephony/SignalStrength;
    invoke-direct {v3, p1}, Landroid/telephony/SignalStrength;-><init>(Landroid/telephony/SignalStrength;)V
    invoke-virtual {v3, v2, v2}, Landroid/telephony/SignalStrength;->setOEMLevel(II)V
    move-object p1, v3
"""


def patch(source, methods):
    start = source.index(METHOD + "\n")
    end = source.index(".end method", start)
    method = source[start:end]
    line = "    .line 147\n"
    invoke = "    invoke-virtual {p0, v0, v1, p1}, " + PUBLISH
    token = line + invoke
    if (method.count(token) != 1 or method.count("    .registers 4\n") != 1
            or method.count("IOplusPhone;->notifySignalStrength()Z") != 1
            or "Phone;->getSignalStrength()Landroid/telephony/SignalStrength;" not in method):
        raise ValueError("Unexpected signal notification path")
    revised = source[:start] + method.replace("    .registers 4\n", "    .registers 6\n").replace(
        token, FALLBACK + "\n" + line + "    :rc9_publish\n" + invoke
    ) + source[end:]
    before, after = methods(source), methods(revised)
    if before.keys() != after.keys() or {key for key in before if before[key] != after[key]} != {METHOD}:
        raise ValueError("The signal patch would alter another telephony method")
    return revised


def audit_fallback(method):
    """Execute the actual disassembled fallback block against independent fixture inputs."""
    block = method.split("move-result-object p1", 1)[1].split(PUBLISH, 1)[0]
    code = [line.strip() for line in block.splitlines() if line.strip() and not line.strip().startswith(".")]
    labels = {line: index for index, line in enumerate(code) if line.startswith(":")}
    cases = [
        ((0, 0, 4), (4, 4, 4)), ((0, 0, 2), (2, 2, 2)), ((0, 0, 0), (0, 0, 0)),
        ((0, 0, -1), (0, 0, -1)), ((3, 2, 4), (3, 2, 4)),
        ((0, 2, 4), (0, 2, 4)), ((3, 0, 4), (3, 0, 4)), (None, None),
    ]
    for initial, expected in cases:
        measured = list(initial) if initial is not None else None
        registers = {"p1": measured}
        index, result = 0, None
        for _ in range(len(code)):
            operation = code[index]
            branch = re.fullmatch(r"(if-eqz|if-nez|if-lez) (\w+), (:\w+)", operation)
            if branch:
                test, register, target = branch.groups()
                value = registers[register]
                condition = {"if-eqz": lambda x: x is None or x == 0,
                             "if-nez": lambda x: x is not None and x != 0,
                             "if-lez": lambda x: x <= 0}[test]
                if condition(value):
                    index = labels[target]
                    continue
            elif operation.startswith("invoke-virtual {p1}, Landroid/telephony/SignalStrength;->get"):
                getter = operation.rsplit("->", 1)[1]
                result = registers["p1"][{"getOEMLevel_0()I": 0, "getOEMLevel_1()I": 1, "getLevel()I": 2}[getter]]
            elif operation == "move-result v2":
                registers["v2"] = result
            elif operation == "new-instance v3, Landroid/telephony/SignalStrength;":
                registers["v3"] = []
            elif operation == "invoke-direct {v3, p1}, Landroid/telephony/SignalStrength;-><init>(Landroid/telephony/SignalStrength;)V":
                registers["v3"].extend(registers["p1"])
            elif operation == "invoke-virtual {v3, v2, v2}, Landroid/telephony/SignalStrength;->setOEMLevel(II)V":
                registers["v3"][:2] = [registers["v2"], registers["v2"]]
            elif operation == "move-object p1, v3":
                registers["p1"] = registers["v3"]
            elif operation.startswith("invoke-virtual {p0, v0, v1, p1},"):
                break
            elif not operation.startswith(":"):
                raise ValueError(f"Unexpected signal fallback instruction: {operation}")
            index += 1
        else:
            raise ValueError("Signal fixture cannot reach the existing registry invocation")
        published = tuple(registers["p1"]) if registers["p1"] is not None else None
        untouched = tuple(measured) if measured is not None else None
        if published != expected or untouched != initial:
            raise ValueError(f"Signal fixture failed for {initial!r}: {published!r}, {untouched!r}")
    return len(cases)


def stage(source, output):
    dex = runpy.run_path(str(HERE / "build-rc9-exynos-incoming-call-classpath.py"))
    fs = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    digest = dex["sha256"]
    if digest(source) != SOURCE_SYSTEM:
        raise ValueError("Unexpected current RC9 System")
    java = ["java", "-cp", str(TOOLS / "apktool.jar")]
    disassemble = java + ["com.android.tools.smali.baksmali.Main", "disassemble", "--jobs", "8"]
    assemble = java + ["com.android.tools.smali.smali.Main", "assemble", "--api", "29", "--jobs", "8"]

    def inventory(directory):
        return {path.relative_to(directory): sha256(dex["class_text"](path).encode()).hexdigest()
                for path in directory.rglob("*.smali")}

    with (tempfile.TemporaryDirectory(prefix="rc9-signal-dex-", dir="/var/tmp") as directory,
          tempfile.TemporaryDirectory(prefix="rc9-signal-stage-", dir=output.parent) as publication):
        scratch = Path(directory)
        release = Path(publication) / "verified"
        release.mkdir()
        original, edited = scratch / "original.jar", release / "telephony-common.jar"
        original.write_bytes(subprocess.check_output([
            TOOLS / "dump.erofs", "--cat", "--path=/system/framework/telephony-common.jar", source,
        ]))
        if digest(original) != SOURCE_JAR:
            raise ValueError("No exact preexisting call and initial-attach telephony JAR")
        original_dex, new_dex = scratch / "before.dex", scratch / "after.dex"
        smali, checked = scratch / "original", scratch / "checked"
        with ZipFile(original) as archive:
            entry, = [name for name in archive.namelist() if dex["DEX_NAME"].fullmatch(name)
                      and b"Lcom/android/internal/telephony/DefaultPhoneNotifier;\0" in archive.read(name)]
            original_dex.write_bytes(archive.read(entry))
            dex["verify_dex"](original_dex.read_bytes())
            subprocess.run([*disassemble, "-o", smali, original_dex], check=True)
            before = inventory(smali)
            selected = smali / NOTIFIER
            selected.write_text(patch(selected.read_text(), dex["methods"]))
            intended = inventory(smali)
            subprocess.run([*assemble, "-o", new_dex, smali], check=True)
            payload = new_dex.read_bytes()
            dex["verify_dex"](payload)
            if payload[:8] != original_dex.read_bytes()[:8]:
                raise ValueError("The DEX version changed")
            subprocess.run([*disassemble, "-o", checked, new_dex], check=True)
            after = inventory(checked)
            unexpected = sorted(name for name in intended.keys() | after.keys()
                                if intended.get(name) != after.get(name))
            if unexpected:
                first = unexpected[0]
                if first not in intended or first not in after:
                    raise ValueError(f"The DEX round trip changed class inventory: {unexpected[:6]}")
                detail = list(difflib.unified_diff(dex["class_text"](smali / first).splitlines(),
                                                   dex["class_text"](checked / first).splitlines(),
                                                   n=2))
                raise ValueError(f"The DEX round trip differs in {unexpected[:6]}:\n" + "\n".join(detail[:45]))
            if before.keys() != after.keys() or {name for name in before if before[name] != after[name]} != {NOTIFIER}:
                raise ValueError("The DEX round trip changed an unrelated class")
            fixtures = audit_fallback(dex["methods"]((checked / NOTIFIER).read_text())[METHOD])
            with ZipFile(edited, "x") as rebuilt:
                rebuilt.comment = archive.comment
                for item in archive.infolist():
                    rebuilt.writestr(copy.copy(item), payload if item.filename == entry else archive.read(item))
            with ZipFile(edited) as rebuilt:
                if rebuilt.testzip() or archive.namelist() != rebuilt.namelist() or any(
                    rebuilt.read(name) != (payload if name == entry else archive.read(name))
                    for name in archive.namelist()
                ):
                    raise ValueError("The rebuilt telephony JAR differs beyond the verified DEX")
        jar_sha, metadata_sha = digest(edited), sha256(fs["verity_metadata"](edited.read_bytes())).hexdigest()
        print(f"Verified {fixtures} exact DEX fallback fixtures and {len(before) - 1} unchanged classes", flush=True)
        fs["stage"](source, edited, release / "system.img", expected_jar=jar_sha, expected_verity=metadata_sha,
                    source_sha256=SOURCE_SYSTEM, source_telephony_sha256=SOURCE_JAR)
        (release / "signal-bars-dex-receipt.json").write_text(json.dumps({
            "source_telephony_sha256": SOURCE_JAR, "telephony_sha256": jar_sha, "fsverity_sha256": metadata_sha,
            "dex": entry, "only_class": str(NOTIFIER), "only_method": METHOD, "fixtures_passed": fixtures,
            "unchanged_classes": len(before) - 1, "source_measurement_unchanged": True,
            "framework_jar_changed": False, "systemui_changed": False, "handset_execution_verified": False,
        }, indent=2) + "\n")
        release.rename(output)


def package(source, staged, updater, output, vendor, odm, system_ext, product, my_product):
    companions = {"system_ext": system_ext, "vendor": vendor, "odm": odm,
                  "product": product, "my_product": my_product}
    if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in companions.values()):
        raise ValueError("Expected exact verified companion partition hashes")
    fs = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    radio = runpy.run_path(str(HERE / "package-rc9-default-initial-attach.py"))
    profile = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    current = runpy.run_path(str(HERE / "build-rc9-consolidated-a2dp.py"))["IMAGES"]
    pack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    dex = radio["verify_receipt"](staged / "signal-bars-dex-receipt.json", {
        "source_telephony_sha256": SOURCE_JAR, "only_class": str(NOTIFIER), "only_method": METHOD,
        "source_measurement_unchanged": True, "framework_jar_changed": False, "systemui_changed": False,
    })
    jar, sidecar = fs["JAR"], fs["VERITY"]
    receipt = radio["verify_receipt"](staged / "system-receipt.json", {
        "model": "SM-G998B", "source_sha256": SOURCE_SYSTEM, "image_bytes": fs["IMAGE_BYTES"],
        "only_changed_files": [str(jar), str(sidecar)], "jar_sha256": dex["telephony_sha256"],
        "jar_fsverity_metadata_sha256": dex["fsverity_sha256"], "all_filesystem_metadata_verified": True,
        "erofs_check_passed": True, "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
    })
    physical = dict(profile["PHYSICAL_COMPANIONS"], vendor_boot=current["vendor_boot"][1])
    total, core = fs["IMAGE_BYTES"], fs["CORE_BYTES"]

    def validate_delta(ranges, _positions, block):
        if block != fs["BLOCK"] or not any(start * block < core for start, _ in ranges) or not any(
            end * block > core for _, end in ranges
        ):
            raise ValueError("Expected both filesystem and hashtree changes")

    with tempfile.TemporaryDirectory(prefix="rc9-signal-sign-", dir=output.parent) as directory:
        release = Path(directory) / "verified"
        release.mkdir()
        pack["build_pair"](
            updater, source, staged / "system.img", release, partition="system", label="signal-bars",
            mount_pattern=MOUNTS, expected_hashes=(SOURCE_SYSTEM, receipt["system_sha256"]), image_bytes=total,
            validate_delta=validate_delta, companion_hashes=companions, include_preflight=True,
            reproducible=True, guard_factory=lambda before, after: profile["STAGE"]["PROFILES"]["guard"](
                before, after, total, companions, partition="system", mount_pattern=MOUNTS,
                description="RC9 signal bars", physical_companions=physical),
        )
        release.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    action = cli.add_subparsers(dest="action", required=True)
    for name in ("stage", "package"):
        parser = action.add_parser(name)
        for argument in ("source", "output"):
            parser.add_argument(f"--{argument}", type=Path, required=True)
        if name == "package":
            for argument in ("staged", "updater"):
                parser.add_argument(f"--{argument}", type=Path, required=True)
            for argument in ("vendor", "odm", "system-ext", "product", "my-product"):
                parser.add_argument(f"--{argument}", required=True)
    args = vars(cli.parse_args())
    operation = args.pop("action")
    output = args["output"]
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        cli.error("use a new output directory")
    (stage if operation == "stage" else package)(**args)
