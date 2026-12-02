"""Check pinned OTA image digests and donor-vendor AVB key agreement offline."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


SOURCE_DIRECTORY = Path(__file__).resolve().parent
DONOR_DIRECTORY = SOURCE_DIRECTORY.parent / "firmware" / "donor-eu203"
AVB_FOOTER_BYTES = 64
VBMETA_HEADER_BYTES = 256
SHA256_RSA2048 = 1


def signed_metadata(image, partition_bytes):
    with image.open("rb") as stream:
        stream.seek(-AVB_FOOTER_BYTES, 2)
        magic, major, minor, original, offset, size = struct.unpack(
            ">4sIIQQQ", stream.read(36)
        )
        if magic != b"AVBf" or not 0 < original <= offset < offset + size <= partition_bytes - AVB_FOOTER_BYTES:
            raise ValueError(f"{image.name} has an invalid AVB footer")
        if not VBMETA_HEADER_BYTES <= size <= 1024 * 1024:
            raise ValueError(f"{image.name} has an unexpected vbmeta size")
        stream.seek(offset)
        vbmeta = stream.read(size)
    if vbmeta[:4] != b"AVB0":
        raise ValueError(f"{image.name} is missing its AVB0 header")

    auth_size, auxiliary_size, algorithm = struct.unpack_from(">QQI", vbmeta, 12)
    if algorithm != SHA256_RSA2048 or VBMETA_HEADER_BYTES + auth_size + auxiliary_size != len(vbmeta):
        raise ValueError(f"{image.name} has unexpected vbmeta blocks or signing algorithm")
    hash_offset, hash_size, sig_offset, sig_size, key_offset, key_size = struct.unpack_from(">QQQQQQ", vbmeta, 32)
    auth = vbmeta[VBMETA_HEADER_BYTES:VBMETA_HEADER_BYTES + auth_size]
    auxiliary = vbmeta[VBMETA_HEADER_BYTES + auth_size:]
    signed = vbmeta[:VBMETA_HEADER_BYTES] + auxiliary
    signature = auth[sig_offset:sig_offset + sig_size]
    key = auxiliary[key_offset:key_offset + key_size]
    if (hash_size != 32 or len(signature) != 256 or sig_size != 256 or len(key) != 520 or key_size != 520
            or auth[hash_offset:hash_offset + hash_size] != hashlib.sha256(signed).digest()):
        raise ValueError(f"{image.name} has invalid vbmeta authentication data")
    return [major, minor], original, key, signature, signed


def verify_image(row, expected_key):
    name = row["name"]
    image = DONOR_DIRECTORY / "aux-images" / f"{name}.img"
    with image.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    size = image.stat().st_size
    if size != row["image_bytes"] or digest != row["sha256"]:
        raise ValueError(f"{image.name} differs from the pinned OTA manifest")
    footer_version, original, key, signature, signed = signed_metadata(image, size)
    if key != expected_key:
        raise ValueError(f"{image.name} embeds a key that differs from donor vendor")

    modulus = int.from_bytes(key[8:264], "big")
    public_key = rsa.RSAPublicNumbers(65537, modulus).public_key()
    public_key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    return {
        "partition": name,
        "packed_bytes": size,
        "partition_sha256": digest,
        "footer_version": footer_version,
        "filesystem_bytes": original,
        "vbmeta_algorithm": "SHA256_RSA2048",
        "signature_verified": True,
        "embedded_pubkey_sha256": hashlib.sha256(key).hexdigest(),
        "matches_donor_vendored_public_key": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-incomplete", action="store_true", help="report the complete images currently staged")
    args = parser.parse_args()

    pinned = json.loads((SOURCE_DIRECTORY / "eu-donor-range-manifest.json").read_text(encoding="utf-8"))
    references = DONOR_DIRECTORY / "vendor-fstab-references"
    evidence = json.loads((references / "reference-inventory.json").read_text(encoding="utf-8"))
    key_record = next(row for row in evidence["files"] if row["path"] == "/etc/oplus_avb.pubkey")
    key = (references / "oplus_avb.pubkey").read_bytes()
    if (evidence["version"] != pinned["version"] or key[:4] != (2048).to_bytes(4, "big")
            or len(key) != 520 or hashlib.sha256(key).hexdigest() != key_record["sha256"]):
        raise ValueError("Donor vendor public key and provenance do not agree")

    expected = tuple(row for row in pinned["partitions"] if row["name"].startswith("my_"))
    if len(expected) != 8:
        raise ValueError("Unexpected auxiliary partition count")
    rows = expected
    if args.allow_incomplete:
        rows = tuple(row for row in expected if (DONOR_DIRECTORY / "aux-images" / f"{row['name']}.img").is_file())
    records = [verify_image(row, key) for row in rows]
    report = {
        "version": pinned["version"],
        "checks": "Pinned complete-image SHA-256, vbmeta signature and embedded public key against verified donor vendor",
        "records": records,
    }
    (DONOR_DIRECTORY / "aux-avb-verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(records)} auxiliary images against the pinned release and donor public key.")


if __name__ == "__main__":
    main()
