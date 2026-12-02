#!/usr/bin/env python3
"""Sign a rebuilt factory runtime APEX with separate, caller-supplied keys."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import zipfile


BLOCK_BYTES = 4096
ZIP_LOCAL_HEADER_BYTES = 30
AVB_MEMBER = "apex_payload.img"
MANIFEST_MEMBER = "apex_manifest.pb"
KEY_MEMBER = "apex_pubkey"


def run(arguments):
    return subprocess.check_output(arguments, text=True, stderr=subprocess.STDOUT)


def public_signing_inputs(avb_key, container_key, container_cert):
    # The package key must be an unencrypted PKCS#8 DER input for apksigner.
    subprocess.run(["openssl", "pkcs8", "-inform", "DER", "-nocrypt", "-in", container_key],
                   check=True, stdout=subprocess.DEVNULL)
    avb_public = subprocess.check_output(["openssl", "pkey", "-in", avb_key, "-passin", "pass:",
                                          "-pubout", "-outform", "DER"])
    container_public = subprocess.check_output(["openssl", "pkey", "-in", container_key,
                                                "-inform", "DER", "-passin", "pass:", "-pubout", "-outform", "DER"])
    certificate_public_pem = subprocess.check_output(["openssl", "x509", "-in", container_cert, "-pubkey", "-noout"])
    certificate_public = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"],
                                                  input=certificate_public_pem)
    if container_public != certificate_public:
        raise ValueError("The APK container key does not match its certificate")
    if avb_public == container_public:
        raise ValueError("The runtime APEX AVB and APK container need different private keys")
    certificate_der = subprocess.check_output(["openssl", "x509", "-in", container_cert, "-outform", "DER"])
    return sha256(avb_public).hexdigest(), sha256(certificate_der).hexdigest()


def package_apex(donor, payload, payload_public_key, output):
    with zipfile.ZipFile(donor) as source, zipfile.ZipFile(output, "x") as staged:
        for entry in source.infolist():
            if entry.filename.startswith("META-INF/") or entry.filename in {AVB_MEMBER, KEY_MEMBER, "apex_build_info.pb"}:
                continue
            metadata = zipfile.ZipInfo(entry.filename)
            metadata.compress_type = entry.compress_type
            metadata.external_attr = entry.external_attr
            staged.writestr(metadata, source.read(entry))
        bundled_key = zipfile.ZipInfo(KEY_MEMBER)
        bundled_key.compress_type = zipfile.ZIP_STORED
        bundled_key.external_attr = 0o100644 << 16
        staged.writestr(bundled_key, payload_public_key.read_bytes())
        entry = zipfile.ZipInfo(AVB_MEMBER)
        entry.compress_type = zipfile.ZIP_STORED
        entry.external_attr = 0o100644 << 16
        assert staged.fp is not None
        base_offset = staged.fp.tell() + ZIP_LOCAL_HEADER_BYTES + len(AVB_MEMBER.encode("ascii"))
        padding = -(base_offset + 6) % BLOCK_BYTES
        entry.extra = struct.pack("<HHH", 0xD935, padding + 2, BLOCK_BYTES) + bytes(padding)
        staged.writestr(entry, payload.read_bytes())


def validate_apex(candidate, donor, expected_payload, expected_public_key):
    with zipfile.ZipFile(candidate) as archive, zipfile.ZipFile(donor) as original, candidate.open("rb") as binary:
        if archive.testzip() is not None:
            raise ValueError("APEX ZIP integrity check failed")
        entry = archive.getinfo(AVB_MEMBER)
        binary.seek(entry.header_offset)
        header = binary.read(ZIP_LOCAL_HEADER_BYTES)
        if header[:4] != b"PK\x03\x04":
            raise ValueError("Invalid local payload header")
        name_length, extra_length = struct.unpack_from("<HH", header, 26)
        payload_offset = entry.header_offset + ZIP_LOCAL_HEADER_BYTES + name_length + extra_length
        if entry.compress_type != zipfile.ZIP_STORED or payload_offset % BLOCK_BYTES:
            raise ValueError("APEX payload requires page alignment and uncompressed storage")
        if archive.read(AVB_MEMBER) != expected_payload.read_bytes() or archive.read(KEY_MEMBER) != expected_public_key.read_bytes():
            raise ValueError("APEX payload or bundled key changed when packaging")
        for member in (MANIFEST_MEMBER, "AndroidManifest.xml"):
            if archive.read(member) != original.read(member):
                raise ValueError(f"Factory package manifest changed: {member}")
    return payload_offset


def sign(args):
    avb_spki_sha256, certificate_sha256 = public_signing_inputs(args.avb_key, args.container_key, args.container_cert)
    args.output.mkdir()
    avb_pubkey = args.output / "apex_pubkey"
    avb_payload = args.output / AVB_MEMBER
    unsigned_apex = args.output / "unsigned-container.apex"
    signed_apex = args.output / "com.android.runtime.apex"
    shutil.copyfile(args.payload, avb_payload)
    with zipfile.ZipFile(args.donor) as donor_archive:
        manifest = donor_archive.read(MANIFEST_MEMBER)
    run([
        args.avbtool, "add_hashtree_footer", "--do_not_generate_fec", "--algorithm", "SHA256_RSA4096",
        "--hash_algorithm", "sha256", "--key", args.avb_key, "--prop", "apex.key:com.android.runtime",
        "--salt", sha256(manifest).hexdigest(), "--image", avb_payload,
    ])
    avb_result = run([args.avbtool, "verify_image", "--image", avb_payload, "--key", args.avb_key])
    if "Successfully verified sha256 hashtree" not in avb_result:
        raise ValueError("Signed runtime payload hashtree verification was incomplete")
    run([args.avbtool, "extract_public_key", "--key", args.avb_key, "--output", avb_pubkey])

    package_apex(args.donor, avb_payload, avb_pubkey, unsigned_apex)
    run([
        args.apksigner, "sign", "--key", args.container_key, "--cert", args.container_cert,
        "--min-sdk-version", "29", "--v1-signing-enabled", "false", "--v2-signing-enabled", "true", "--v3-signing-enabled", "true",
        "--v4-signing-enabled", "false", "--out", signed_apex, unsigned_apex,
    ])
    apk_result = run([args.apksigner, "verify", "--verbose", "--print-certs", signed_apex])
    if "Verified using v3 scheme (APK Signature Scheme v3): true" not in apk_result:
        raise ValueError("Container signature v3 was not verified")
    signer = re.search(r"(?m)^Signer #1 certificate SHA-256 digest: ([a-fA-F0-9]{64})\s*$", apk_result)
    if not signer or signer[1].lower() != certificate_sha256 or "Number of signers: 1" not in apk_result:
        raise ValueError("Verified container signer differs from the supplied certificate")
    aligned_offset = validate_apex(signed_apex, args.donor, avb_payload, avb_pubkey)
    report = {
        "scope": "Signed factory-module test. Installation requires a new verified boot image and boot validation.",
        "container_sha256": sha256(signed_apex.read_bytes()).hexdigest(),
        "bundled_avb_public_key_sha256": sha256(avb_pubkey.read_bytes()).hexdigest(),
        "avb_public_spki_sha256": avb_spki_sha256,
        "container_certificate_sha256": certificate_sha256,
        "separate_payload_and_container_keys": True,
        "unsigned_filesystem_sha256": sha256(args.payload.read_bytes()).hexdigest(),
        "donor_container_sha256": sha256(args.donor.read_bytes()).hexdigest(),
        "payload_offset": aligned_offset,
        "payload_storage": "stored",
        "avb_algorithm": "SHA256_RSA4096",
        "avb_hashtree_verified": True,
        "apk_signature_v3_verified": True,
        "manifests_unchanged": True,
    }
    (args.output / "signed-readback.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "apk-signature.txt").write_text(apk_result, encoding="utf-8")
    print(f"Verified signed runtime APEX with SHA-256 {report['container_sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("donor", type=Path)
    parser.add_argument("avb_key", type=Path)
    parser.add_argument("container_key", type=Path)
    parser.add_argument("container_cert", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--avbtool", type=Path, default=Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/avbtool"))
    parser.add_argument("--apksigner", type=Path, default=Path("/opt/codex-rom/p3s-codec-sdk/apksigner"))
    sign(parser.parse_args())


if __name__ == "__main__":
    main()
