"""Verify one public OnePlus 15 firmware query without scanning USB or downloading an OTA."""

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import requests

from oplus_tool import tracker


EXPECTED_VERSION = "CPH2747_17.0.1.203(EX01)"
EXPECTED_MD5 = "a961d71af8960865d29b2c8e1000c98e"
ALLOWED_DOMAINS = (".allawnos.com", ".allawnfs.com", ".allawnofs.com", ".allawntech.com")


def probe(url):
    origin = urlsplit(url)
    if origin.scheme != "https" or not origin.hostname or not origin.hostname.endswith(ALLOWED_DOMAINS):
        return {"outcome": "unexpected_ota_origin"}
    # The tagged tool documents this resolver for public downloadCheck URLs.
    # A PKI-only endpoint requires an authorized vendor workflow.
    if origin.path.endswith("/download"):
        return {"outcome": "vendor_authorization_required"}
    resolved = tracker.resolve_url(url)
    cdn = urlsplit(resolved)
    if cdn.scheme != "https" or not cdn.hostname or not cdn.hostname.endswith(ALLOWED_DOMAINS):
        return {"outcome": "unexpected_cdn_origin"}
    with requests.get(resolved, headers={"Range": "bytes=0-3"}, stream=True,
                      allow_redirects=False, timeout=(8, 15)) as reply:
        header = reply.raw.read(4)
        report = {
            "outcome": "archive_verified" if header == b"PK\x03\x04" else "zip_header_unavailable",
            "status": reply.status_code,
            "host": cdn.hostname,
            "content_range": reply.headers.get("Content-Range"),
            "content_type": reply.headers.get("Content-Type"),
        }
    if report["outcome"] == "archive_verified":
        # Keep the ephemeral signed query out of command output.
        destination = Path("resolved-eu-donor.local.json")
        temporary = destination.with_suffix(".tmp")
        temporary.write_text(json.dumps({"url": resolved, "version": EXPECTED_VERSION,
                                         "md5": EXPECTED_MD5}), encoding="utf-8")
        temporary.replace(destination)
    return report


def query_native_catalog():
    options = tracker.QueryOptions("CPH2747", "eu", "", suffixes="C")
    channel, config = next((label, candidate) for label, candidate in tracker.build_queries(options)
                           if candidate.mode == "manual")
    result = tracker.upstream.query_update(config)
    packages = tracker.normalize_result(result, config, channel, options) if result.success else []
    exact = next((record for record in packages if record.version == EXPECTED_VERSION and
                  record.md5.lower() == EXPECTED_MD5), None)
    print(json.dumps({"source": "OPPOFirmwareTool v1.0.8 manual public query", "model": options.model,
                      "region": options.region, "reported_ota": config.ota_version,
                      "response_code": result.response_code,
                      "packages": [{"version": record.version, "kind": record.kind, "ota": record.ota,
                                    "md5": record.md5, "component": record.component,
                                    "size": record.size} for record in packages]}, ensure_ascii=True))
    if exact:
        report = probe(exact.url)
        print(json.dumps(report))
        return report["outcome"] == "archive_verified"
    return False


def main():
    if sys.argv[1:] not in ([], ["--refresh"]):
        raise SystemExit("Usage: probe_public_coloros.py [--refresh]")
    if not sys.argv[1:] and query_native_catalog():
        return
    # This publisher documents the query as its public firmware metadata API.
    response = requests.get("https://oosdownloader-gui.fly.dev/api/oneplus/oneplus_15/EU/full/info", timeout=(8, 15))
    response.raise_for_status()
    metadata = response.json()
    if metadata.get("version_number") != EXPECTED_VERSION or metadata.get("md5sum") != EXPECTED_MD5:
        print(json.dumps({"outcome": "metadata_no_longer_matches_exact_donor"}))
        raise SystemExit(2)
    report = probe(metadata["download_url"])
    print(json.dumps({"source": "public full-package metadata", **report}))
    if report["outcome"] != "archive_verified":
        raise SystemExit(2)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Request exception messages may contain the full signed URL.
        print(json.dumps({"error_type": type(error).__name__}))
        sys.exit(1)
