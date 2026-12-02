#!/usr/bin/env python3
"""Create and check a detached Android recovery whole-file ZIP signature."""

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from zipfile import ZipFile


SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")
DATA = bytes.fromhex("06092a864886f70d010701")
SHA256 = bytes.fromhex("0609608648016503040201")
RSA_ENCRYPTION = bytes.fromhex("06092a864886f70d010101")
EOCD = b"PK\x05\x06"
AOSP_PUBLIC_TEST_CERT = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"


def openssl(*arguments, payload=None):
    result = subprocess.run(["openssl", *(str(arg) for arg in arguments)], input=payload,
                            capture_output=True, check=False)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip())
    return result.stdout


def element(tag, payload):
    count = len(payload)
    if count < 128:
        encoded_count = bytes((count,))
    else:
        size = (count.bit_length() + 7) // 8
        encoded_count = bytes((0x80 | size,)) + count.to_bytes(size, "big")
    return bytes((tag,)) + encoded_count + payload


def sequence(*elements):
    return element(0x30, b"".join(elements))


def parse_der(data, offset=0):
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7f
        if count not in (1, 2, 3, 4):
            raise ValueError("Unsupported DER length")
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    end = start + length
    if end > len(data):
        raise ValueError("Truncated DER")
    return tag, data[start:end], end


def issuer_and_serial(cert):
    tag, fields, end = parse_der(cert)
    if tag != 0x30 or end != len(cert):
        raise ValueError("Expected one PEM X.509 signing certificate")
    tag, tbs, _ = parse_der(fields)
    if tag != 0x30:
        raise ValueError("Invalid X.509 certificate")
    cursor = parse_der(tbs)[2] if tbs[0] == 0xa0 else 0
    tag, _, serial_end = parse_der(tbs, cursor)
    if tag != 2:
        raise ValueError("Missing certificate serial number")
    _, _, signature_end = parse_der(tbs, serial_end)
    tag, _, issuer_end = parse_der(tbs, signature_end)
    if tag != 0x30:
        raise ValueError("Missing X.509 issuer")
    return sequence(tbs[signature_end:issuer_end], tbs[cursor:serial_end])


def sha256_prefix(file, size):
    remaining = size
    digest = hashlib.sha256()
    with file.open("rb") as source:
        while remaining:
            data = source.read(min(remaining, 1 << 20))
            if not data:
                raise ValueError("ZIP truncated during signing")
            digest.update(data)
            remaining -= len(data)
    return digest.digest()


def cert_der(path):
    cert = openssl("x509", "-in", path, "-outform", "DER")
    if hashlib.sha256(cert).hexdigest() == AOSP_PUBLIC_TEST_CERT:
        raise ValueError("The public AOSP test signing identity is unsuitable for this package")
    return cert


def digest_method(oid):
    return sequence(oid, b"\x05\x00")


def envelope(cert, signature):
    version = b"\x02\x01\x01"
    signer = sequence(version, issuer_and_serial(cert), digest_method(SHA256),
                      digest_method(RSA_ENCRYPTION), element(0x04, signature))
    signed = sequence(version, element(0x31, digest_method(SHA256)), sequence(DATA),
                      element(0xa0, cert), element(0x31, signer))
    return sequence(SIGNED_DATA, element(0xa0, signed))


def verify_digest(certificate, signature, digest):
    with tempfile.TemporaryDirectory(prefix="p3s-ota-signature-") as directory:
        public = Path(directory) / "owner.pub"
        signed = Path(directory) / "owner.sig"
        public.write_bytes(openssl("x509", "-in", certificate, "-pubkey", "-noout"))
        signed.write_bytes(signature)
        openssl("pkeyutl", "-verify", "-pubin", "-inkey", public, "-sigfile", signed,
                "-pkeyopt", "rsa_padding_mode:pkcs1", "-pkeyopt", "digest:sha256", payload=digest)


def sign_zip(path, key, certificate):
    certificate_der = cert_der(certificate)
    length = path.stat().st_size
    with path.open("rb") as package:
        package.seek(-22, os.SEEK_END)
        eocd = package.read(22)
    if len(eocd) != 22 or not eocd.startswith(EOCD) or eocd[-2:] != b"\0\0":
        raise ValueError("The unsigned ZIP must end with one uncommented EOCD record")
    covered_bytes = length - 2
    zip_digest = sha256_prefix(path, covered_bytes)
    signature = openssl("pkeyutl", "-sign", "-inkey", key, "-pkeyopt", "rsa_padding_mode:pkcs1",
                        "-pkeyopt", "digest:sha256", payload=zip_digest)
    verify_digest(certificate, signature, zip_digest)
    signed_envelope = envelope(certificate_der, signature)
    comment_size = len(signed_envelope) + 6
    comment = signed_envelope + struct.pack("<HHH", comment_size, 0xffff, comment_size)
    if EOCD in comment:
        raise ValueError("Reserved ZIP marker is present within the generated signature")
    with path.open("r+b") as package:
        package.seek(covered_bytes)
        package.write(struct.pack("<H", comment_size))
        package.write(comment)
    with ZipFile(path) as package:
        if package.comment != comment:
            raise ValueError("The signed ZIP comment failed readback")
    actual_digest = sha256_prefix(path, covered_bytes)
    if actual_digest != zip_digest:
        raise ValueError("The signed ZIP data changed")
    return {"certificate_sha256": hashlib.sha256(certificate_der).hexdigest(),
            "signed_prefix_sha256": zip_digest.hex(), "signed_bytes": covered_bytes,
            "signature_comment_bytes": comment_size}
