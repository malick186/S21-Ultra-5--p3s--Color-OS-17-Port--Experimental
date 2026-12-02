#!/usr/bin/env python3
"""Stream a signed p3s payload ZIP, with a separately gated recovery installer."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import threading
from zipfile import ZIP_STORED, ZipFile


BLOCK = 4096
SUPER = 11744051200
GROUP_LIMIT = 11739856896
PARTITIONS = ("system", "vendor", "system_ext", "product", "odm", "my_product", "my_engineering", "my_carrier",
              "my_region", "my_heytap", "my_stock", "my_bigball", "my_manifest")
PHYSICAL_ORDER = ("dtbo", "vendor_boot", "boot", "vbmeta_system", "vbmeta")
PIT_BYTES = {"super": SUPER, "recovery": 67108864, "boot": 67108864, "vendor_boot": 67108864,
             "dtbo": 8388608, "vbmeta": 65536, "vbmeta_system": 65536}
SIGNING = runpy.run_path(str(Path(__file__).resolve().with_name("ota-sign.py")))
UPDATE_PATH = "META-INF/com/google/android/"
UPDATER_SHA256 = "28378c9dcae8a0e6035e5f90e66c2a128eab3cce2982e43aa33424542507664a"
DEVICE_CHECK = "p3s-owner-device-check.sh"
RECOVERY_TMP = "/tmp/" + DEVICE_CHECK


def image_blocks(size):
    if size <= 0 or size % BLOCK:
        raise ValueError("A partition payload is not a nonempty 4 KiB-aligned image")
    return size // BLOCK


def transfer(size):
    blocks = image_blocks(size)
    return f"4\n{blocks}\n0\n0\nnew 2,0,{blocks}\n"


def chunk_stream(input_plan):
    for piece in input_plan:
        count = piece["bytes"]
        digest = hashlib.sha256()
        with Path(piece["path"]).open("rb") as file:
            while count:
                part = file.read(min(count, 1 << 20))
                if not part:
                    raise ValueError(f"Premature end of {Path(piece['path']).name}")
                count -= len(part)
                digest.update(part)
                yield part
        if digest.hexdigest() != piece["sha256"]:
            raise ValueError(f"The signed source {Path(piece['path']).name} changed")


def compressed_stream(chunks, options, receive):
    failure = []
    with subprocess.Popen(["brotli", *options], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        def upload():
            try:
                with proc.stdin:
                    for chunk in chunks:
                        proc.stdin.write(chunk)
            except Exception as error:
                failure.append(error)
        worker = threading.Thread(target=upload)
        worker.start()
        try:
            with proc.stdout:
                receive(proc.stdout)
            error_text = proc.stderr.read().decode(errors="replace")
            status = proc.wait()
        except BaseException:
            proc.kill()
            raise
        finally:
            worker.join()
        if failure:
            raise failure[0]
        if status != 0:
            raise ValueError(f"Brotli failed: {error_text.strip()}")


def write_payloads(pack, plan):
    records = {}
    for name, pieces in plan["dynamic_inputs"].items():
        digest = hashlib.sha256()
        def hashing():
            for data in chunk_stream(pieces):
                digest.update(data)
                yield data
        member = f"{name}.new.dat.br"
        bytes_total = sum(piece["bytes"] for piece in pieces)
        pack.writestr(f"{name}.transfer.list", transfer(bytes_total))
        pack.writestr(f"{name}.patch.dat", b"")
        with pack.open(member, "w", force_zip64=True) as target:
            compressed_stream(hashing(), ["-q", "1", "-c"], lambda stream: shutil.copyfileobj(stream, target, 1 << 20))
        records[name] = {"bytes": bytes_total, "sha256": digest.hexdigest()}
        print(f"Streamed {name} into the package.", flush=True)
    for name, piece in plan["physical_inputs"].items():
        with pack.open(f"{name}.img", "w", force_zip64=True) as target:
            for data in chunk_stream([piece]):
                target.write(data)
        records[name] = {"bytes": piece["bytes"], "sha256": piece["sha256"]}
    return records


def readback(pack, plan, records):
    for name, record in records.items():
        digest = hashlib.sha256()
        total = 0
        def hash_file(stream):
            nonlocal total
            while data := stream.read(1 << 20):
                total += len(data)
                digest.update(data)
        if name in plan["dynamic_inputs"]:
            with pack.open(f"{name}.new.dat.br") as member:
                compressed_stream(iter(lambda: member.read(1 << 20), b""), ["-d", "-c"], hash_file)
            if pack.read(f"{name}.transfer.list").decode() != transfer(total):
                raise ValueError(f"Transfer list does not match {name}")
        else:
            with pack.open(f"{name}.img") as member:
                hash_file(member)
        if total != record["bytes"] or digest.hexdigest() != record["sha256"]:
            raise ValueError(f"Archive readback disagrees for {name}")
        print(f"Verified packaged {name}.", flush=True)


def gate_recovery(plan_path, plan, proof_path, certificate):
    if proof_path is None:
        raise ValueError("A recovery installer requires independently verified target trust evidence")
    proof = json.loads(proof_path.read_text(encoding="utf-8-sig"))
    approved_certificate = hashlib.sha256(SIGNING["cert_der"](certificate)).hexdigest()
    if (proof.get("model") != "SM-G998B" or proof.get("samsung_build") != "G998BXXSJHZC2"
            or proof.get("approved_vbmeta_key_sha256") != plan["top_public_key_sha256"]
            or proof.get("approved_recovery_certificate_sha256") != approved_certificate
            or proof.get("package_source_plan_sha256") != hashlib.sha256(plan_path.read_bytes()).hexdigest()
            or not all(proof.get(name) is True for name in (
                "strict_enforcing_candidate_policy_verified", "exact_candidate_vintf_verified"))):
        raise ValueError("The exact candidate, approved signing identities, or enforcing trust gates failed")
    state = proof.get("verified_boot_state")
    if proof.get("deployment_lane") == "owner-unlocked":
        bootstrap = plan.get("expected_bootstrap")
        if (state != "orange" or set(bootstrap or ()) != {"recovery", "vbmeta"}
                or proof.get("expected_bootstrap") != bootstrap
                or any(plan["physical_inputs"].get(name, {}).get("bytes") != PIT_BYTES[name]
                       for name in ("boot", "vendor_boot", "dtbo"))
                or not all(proof.get(name) is True for name in (
                    "local_owner_recovery_bootstrap_verified", "local_owner_recovery_certificate_verified",
                    "candidate_runtime_apex_host_verified"))):
            raise ValueError("The owner-unlocked installer requires an exact signed recovery bootstrap")
        return state, "owner-unlocked-recovery-candidate"
    if state not in ("green", "yellow") or not all(proof.get(name) is True for name in (
            "candidate_runtime_apex_activation_verified", "target_bootloader_key_verified",
            "target_recovery_certificate_verified")):
        raise ValueError("The hardware-trusted release requires the verified boot and recovery identities")
    return state, "hardware-trusted-recovery"


def device_check(plan):
    lines = [
        "#!/sbin/sh", "set -eu",
        'fail() { echo "p3s preflight: $*" >&2; exit 1; }',
        'resolved() { real=$(readlink -f "$1") || fail "unresolved block path $1"; '
        '[ -b "$real" ] || fail "not a block device $1"; printf "%s\n" "$real"; }',
        'size_check() { dev=$(resolved "$1"); n=$(cat "/sys/class/block/${dev##*/}/size"); '
        '[ "$n" = "$2" ] || fail "unexpected sector count $1 ($n != $2)"; }',
        'exact_hash() { dev=$(resolved "$1"); blocks=$2; expected=$3; '
        'size_check "$dev" "$((blocks * 8))"; '
        'result=$(dd if="$dev" bs=4096 count="$blocks" 2>/dev/null | sha256sum) '
        '|| fail "readback failed $1"; '
        '[ "${result%% *}" = "$expected" ] || fail "hash mismatch $1"; }',
        'case "$1" in',
        'check)',
        '  for util in readlink cat dd sha256sum sync; do command -v "$util" >/dev/null || fail "missing $util"; done',
    ]
    for name, size in PIT_BYTES.items():
        lines.append(f'  size_check /dev/block/by-name/{name} {size // 512}')
    for name, record in plan.get("expected_bootstrap", {}).items():
        if name not in ("boot", "vendor_boot", "dtbo", "recovery", "vbmeta") or record["bytes"] != PIT_BYTES[name]:
            raise ValueError("Invalid owner-bootstrap presence proof")
        hash_value = record["sha256"]
        if len(hash_value) != 64 or any(ch not in "0123456789abcdef" for ch in hash_value):
            raise ValueError("Invalid owner-bootstrap digest")
        lines.append(f'  exact_hash /dev/block/by-name/{name} {image_blocks(record["bytes"])} {hash_value}')
    lines += [
        '  while read -r dev path rest; do',
        '    case "$path" in',
        '      /system|/system/*|/system_root|/system_root/*|/system_ext|/system_ext/*|'
        '/vendor|/vendor/*|/product|/product/*|/odm|/odm/*|/tmp/vendor|/tmp/vendor/*|/my_*)',
        '        fail "partition $dev is mounted at $path";;',
        '    esac',
        '  done < /proc/mounts',
        '  ;;',
        'verify)',
        '  sync || fail "sync before readback failed"',
        '  exact_hash "$2" "$3" "$4"',
        '  ;;',
        '*) fail "unknown operation";;',
        'esac',
    ]
    return "\n".join(lines) + "\n"


def create_super_empty(tools, sizes, output):
    command = [str(tools / "lpmake"), "--metadata-size", "65536", "--metadata-slots", "2",
               "--device", f"super:{SUPER}:1048576:0", "--group", f"group_basic:{GROUP_LIMIT}", "--output", str(output)]
    for name in PARTITIONS:
        command.extend(["--partition", f"{name}:readonly:{sizes[name]}:group_basic"])
    subprocess.run(command, check=True, capture_output=True)
    data = subprocess.check_output([str(tools / "lpdump"), "--json", str(output)])
    readback_sizes = {row["name"]: int(row["size"]) for row in json.loads(data)["partitions"]}
    if readback_sizes != sizes:
        raise ValueError("The new recovery liblp metadata did not round-trip")


def updater_script(plan, records, verified_state):
    script = [
        'getprop("ro.product.device") == "p3s" || abort("Unexpected device");',
        'getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected hardware model");',
        'getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected stock bootloader");',
        'getprop("ro.boot.rp") == "19" || abort("Unexpected bootloader rollback revision");',
        f'getprop("ro.boot.verifiedbootstate") == "{verified_state}" || abort("Unexpected verified boot state");',
        '(getprop("ro.twrp.version") != "" || getprop("ro.orangefox.boot") == "1") || abort("Unexpected recovery");',
    ]
    if verified_state == "orange":
        script += [
            'getprop("ro.boot.vbmeta.device_state") != "locked" || abort("Locked bootloader");',
            'getprop("ro.boot.flash.locked") != "1" || abort("Locked bootloader");',
        ]
    script += [
        f'assert(package_extract_file("{DEVICE_CHECK}", "{RECOVERY_TMP}"));',
        f'run_program("/sbin/sh", "{RECOVERY_TMP}", "check") == "0" || abort("Device checks failed before writes");',
        'assert(update_dynamic_partitions(package_extract_file("dynamic_partitions_op_list"), '
        'package_extract_file("unsparse_super_empty.img")));',
    ]
    def verify(source, record):
        return (f'run_program("/sbin/sh", "{RECOVERY_TMP}", "verify", {source}, '
                f'"{image_blocks(record["bytes"])}", "{record["sha256"]}") == "0" || abort("Partition readback failed");')
    for name in PARTITIONS:
        target = f'map_partition("{name}")'
        script.append(f'assert(block_image_update({target}, package_extract_file("{name}.transfer.list"), '
                      f'"{name}.new.dat.br", "{name}.patch.dat"));')
        script.append(verify(target, records[name]))
    for name in PHYSICAL_ORDER:
        if name in plan["physical_inputs"]:
            target = f'"/dev/block/by-name/{name}"'
            script.append(f'assert(package_extract_file("{name}.img", {target}));')
            script.append(verify(target, records[name]))
    return "\n".join(script) + "\n"


def recovery_entries(pack, plan, sizes, records, stock_zip, tools, verified_state, scratch):
    with ZipFile(stock_zip) as previous:
        updater = previous.read(UPDATE_PATH + "update-binary")
        if hashlib.sha256(updater).hexdigest() != UPDATER_SHA256:
            raise ValueError("The recovery writer differs from the prior p3s-tested binary")
        pack.writestr(UPDATE_PATH + "update-binary", updater)
    pack.writestr("META-INF/com/android/metadata", "ota-type=BLOCK\npre-device=p3s\n")
    pack.writestr(DEVICE_CHECK, device_check(plan))
    events = ["remove_all_groups", f"add_group group_basic {GROUP_LIMIT}"]
    events += [f"add {name} group_basic" for name in PARTITIONS]
    events += [f"resize {name} {sizes[name]}" for name in PARTITIONS]
    pack.writestr("dynamic_partitions_op_list", "\n".join(events) + "\n")
    metadata = scratch / "unsparse_super_empty.img"
    create_super_empty(tools, sizes, metadata)
    pack.write(metadata, metadata.name)
    pack.writestr(UPDATE_PATH + "updater-script", updater_script(plan, records, verified_state))


def build(plan_path, key, certificate, output, proof=None, prior=None, tools=None):
    plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))
    if (plan["model"], plan["samsung_build"], plan["avb_flags"]) != ("SM-G998B", "G998BXXSJHZC2", 0):
        raise ValueError("The exact SM-G998B C2 and zero-flag AVB plan is required")
    if set(plan["dynamic_inputs"]) != set(PARTITIONS):
        raise ValueError("The AVB plan does not contain all thirteen exact dynamic partitions")
    physical = set(plan["physical_inputs"])
    required = set(PHYSICAL_ORDER) - {"dtbo"}
    if not required <= physical <= set(PHYSICAL_ORDER):
        raise ValueError("Unexpected physical target partition list")
    sizes = {name: sum(piece["bytes"] for piece in pieces) for name, pieces in plan["dynamic_inputs"].items()}
    if sum(sizes.values()) > GROUP_LIMIT:
        raise ValueError("The exact image bytes exceed the Samsung super group budget")
    production = proof is not None
    if production and (prior is None or tools is None):
        raise ValueError("A recovery build requires the pinned recovery binary and matching liblp tools")
    verified_state, mode = (gate_recovery(plan_path, plan, proof, certificate) if production
                            else (None, "signed-development-no-installer"))
    if output.exists() or output.with_suffix(output.suffix + ".receipt.json").exists():
        raise FileExistsError(output)
    if output.parent.stat().st_dev != plan_path.parent.stat().st_dev:
        raise ValueError("The temporary build workspace and requested output must share an allocation volume")
    with tempfile.TemporaryDirectory(prefix="p3s-zip-", dir=plan_path.parent) as tmp:
        scratch = Path(tmp)
        if tools is not None and not production:
            create_super_empty(tools, sizes, scratch / "host-geometry-only.img")
        stream_path = scratch / "incomplete.zip"
        with ZipFile(stream_path, "x", allowZip64=True, compression=ZIP_STORED) as pack:
            pack.writestr("META-INF/com/android/otacert", certificate.read_bytes())
            notes = ("SM-G998B C2 signed owner-unlocked recovery candidate. Requires the exact "
                     "owner recovery and verified package signature. Device boot is untested."
                     if verified_state == "orange" else "SM-G998B C2 signed hardware-trusted recovery package") if production else (
                "SM-G998B C2 signed development payload. This archive has no recovery installer. "
                "Local owner signatures have no demonstrated hardware acceptance.")
            pack.writestr("BUILD-SCOPE.txt", notes + "\n")
            records = write_payloads(pack, plan)
            if production:
                recovery_entries(pack, plan, sizes, records, prior, tools, verified_state, scratch)
            pack.writestr("p3s-image-manifest.json", json.dumps({"scope": mode, "partitions": records},
                                                                 indent=2) + "\n")
        with ZipFile(stream_path) as verified:
            readback(verified, plan, records)
        signature = SIGNING["sign_zip"](stream_path, key, certificate)
        receipt = {"model": "SM-G998B", "scope": mode, "all_payloads_verified_in_zip": True,
                   "recovery_installer_included": production,
                   "liblp_exact_layout_readback": tools is not None,
                   "vbmeta_flags": 0, "signer": signature, "partitions": records}
        os.link(stream_path, output)
        output.with_suffix(output.suffix + ".receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("package_private_key", type=Path)
    parser.add_argument("package_certificate", type=Path)
    parser.add_argument("output_zip", type=Path)
    parser.add_argument("--verified-recovery-trust", type=Path)
    parser.add_argument("--prior-recovery-zip", type=Path)
    parser.add_argument("--liblp-tools", type=Path)
    args = parser.parse_args()
    result = build(args.plan, args.package_private_key, args.package_certificate, args.output_zip,
                   args.verified_recovery_trust, args.prior_recovery_zip, args.liblp_tools)
    print(result["scope"])


if __name__ == "__main__":
    main()
