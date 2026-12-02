#!/usr/bin/env python3
"""Check the recovery whole-file signature format on a disposable ZIP."""

import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from zipfile import ZipFile


TOOLS = Path(__file__).resolve().parent
signing = runpy.run_path(str(TOOLS / "ota-sign.py"))
openssl = signing["openssl"]


def test():
    with tempfile.TemporaryDirectory(prefix="p3s-ota-format-test-") as name:
        root = Path(name)
        key = root / "throwaway-owner.pem"
        certificate = root / "throwaway-owner.x509.pem"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", certificate,
                "-subj", "/CN=SM-G998B Host ZIP Format Check", "-days", "1", "-nodes")
        archive = root / "disposable.zip"
        with ZipFile(archive, "x") as package:
            package.writestr("META-INF/com/android/otacert", certificate.read_bytes())
            package.writestr("sample.txt", "A synthetic recovery ZIP. No firmware or installer.")
        archive_contents = archive.read_bytes()[:-2]
        receipt = signing["sign_zip"](archive, key, certificate)
        with ZipFile(archive) as package:
            assert package.testzip() is None
            length, marker, size = struct.unpack("<HHH", package.comment[-6:])
            assert length == size == len(package.comment) and marker == 0xffff
            envelope = root / "signature.der"
            envelope.write_bytes(package.comment[:-6])
        covered = root / "covered-prefix"
        covered.write_bytes(archive_contents)
        result = openssl("cms", "-verify", "-binary", "-noverify", "-inform", "DER",
                         "-in", envelope, "-content", covered)
        assert result == archive_contents
        covered.write_bytes(archive_contents + b"altered")
        try:
            openssl("cms", "-verify", "-binary", "-noverify", "-inform", "DER",
                    "-in", envelope, "-content", covered)
        except ValueError:
            receipt["tampered_content_rejected"] = True
        else:
            raise ValueError("The independent verifier accepted altered ZIP content")
        receipt["scope"] = "Disposable synthetic ZIP and test key. No device trust claimed."
        receipt["independent_openssl_detached_CMS_verification"] = True
        receipt["zip_crc_readback"] = True
        return receipt


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(json.dumps(test(), indent=2) + "\n")
