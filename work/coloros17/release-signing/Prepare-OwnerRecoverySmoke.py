#!/usr/bin/env python3
"""Create and verify a signed print-only recovery ZIP and a tampered control."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import tempfile
from zipfile import ZipFile


UPDATER = "META-INF/com/google/android/update-binary"
SCRIPT = "META-INF/com/google/android/updater-script"
EXPECTED_UPDATER = "28378c9dcae8a0e6035e5f90e66c2a128eab3cce2982e43aa33424542507664a"
OWNER = "p3s-owner.x509.pem"
SUCCESS = "OWNER_RECOVERY_SIGNATURE_ACCEPTED"


def check_cms(prefix, cms, assumed_identity, openssl):
    return openssl("cms", "-verify", "-nointern", "-certfile", assumed_identity,
                   "-noverify", "-binary", "-inform", "DER", "-in", cms,
                   "-content", prefix) == prefix.read_bytes()


def prepare(prior_zip, key, certificate, store, output):
    signing = runpy.run_path(str(Path(__file__).with_name("ota-sign.py")))
    openssl = signing["openssl"]
    with ZipFile(prior_zip) as prior:
        engine = prior.read(UPDATER)
    if hashlib.sha256(engine).hexdigest() != EXPECTED_UPDATER:
        raise ValueError("The recovery updater differs from the exact p3s-tested binary")
    with ZipFile(store) as trusted:
        owner = trusted.read(OWNER)
        legacy = trusted.read("testkey.x509.pem")
    if owner != certificate.read_bytes():
        raise ValueError("The repacked recovery does not trust this certificate")
    positive = output / "p3s-owner-signature-check.zip"
    negative = output / "p3s-owner-signature-tampered.zip"
    with ZipFile(positive, "x") as package:
        package.writestr(UPDATER, engine)
        package.writestr(SCRIPT, f'ui_print("{SUCCESS}");\n')
    result = signing["sign_zip"](positive, key, certificate)
    with ZipFile(positive) as package:
        comment = package.comment
    with tempfile.TemporaryDirectory(prefix="p3s-recovery-cms-check-") as scratch:
        scratch = Path(scratch)
        prefix = scratch / "signed-prefix"
        cms = scratch / "signature.der"
        previous = scratch / "legacy.pem"
        prefix.write_bytes(positive.read_bytes()[:result["signed_bytes"]])
        cms.write_bytes(comment[:-6])
        previous.write_bytes(legacy)
        if not check_cms(prefix, cms, certificate, openssl):
            raise ValueError("Independent CMS verification failed")
        try:
            check_cms(prefix, cms, previous, openssl)
        except ValueError:
            result["old_test_certificate_rejects_owner_zip"] = True
        else:
            raise ValueError("The old test certificate verified the owner ZIP")
    with negative.open("xb") as destination, positive.open("rb") as source:
        shutil.copyfileobj(source, destination)
    with negative.open("r+b") as destination:
        destination.seek(-7, 2)
        byte = destination.read(1)
        destination.seek(-1, 1)
        destination.write(bytes((byte[0] ^ 1,)))
    with ZipFile(negative) as package:
        if package.testzip() is not None:
            raise ValueError("The tampered control must retain a valid ZIP structure")
    result.update({
        "owner_certificate_from_recovery_ring_verified": True,
        "openssl_detached_cms_verified": True,
        "expected_success_marker": SUCCESS,
        "positive_zip_sha256": hashlib.sha256(positive.read_bytes()).hexdigest(),
        "tampered_zip_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
        "scope": "Print-only signature challenge. No partitions are written by the updater-script.",
    })
    (output / "owner-recovery-smoke.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior_zip", type=Path)
    parser.add_argument("private_key", type=Path)
    parser.add_argument("public_certificate", type=Path)
    parser.add_argument("recovery_keyring", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    prepare(args.prior_zip, args.private_key, args.public_certificate, args.recovery_keyring, args.output)
