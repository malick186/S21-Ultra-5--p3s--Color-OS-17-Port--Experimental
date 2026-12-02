"""Inventory a donor OTA through HTTP Range requests for ZIP and payload metadata."""

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from oplus_tool import payload


def main():
    source = json.loads(Path("resolved-eu-donor.local.json").read_text(encoding="utf-8"))
    uri = urlsplit(source["url"])
    if uri.scheme != "https" or uri.hostname != "gauss-compota-c-fr.allawnofs.com":
        raise ValueError("Unexpected donor CDN")
    info = payload.inspect(source["url"])
    result = {
        "version": source["version"],
        "archive_md5_published": source["md5"],
        "cdn": uri.hostname,
        "url_expiry_unix_utc": parse_qs(uri.query).get("x-oss-expires", [None])[0],
        "remote": info.remote,
        "zip_stores_payload_uncompressed": not info.compressed,
        "payload_offset": info.payload_offset,
        "payload_length": info.payload_size,
        "payload_manifest_bytes": len(info.manifest),
        "uses_source_operations": info.is_delta,
        "payload_partial_update": info.partial_update,
        "ota_metadata": {name: value for name, value in info.metadata.items() if name in {
            "ota-type", "post-build", "post-build-incremental", "post-sdk-level",
            "post-security-patch-level", "pre-device", "post-timestamp",
        }},
        "partitions": [{"name": part.name, "image_bytes": part.size,
                        "payload_data_bytes": part.download_size, "sha256": part.sha256,
                        "source_needed": part.needs_source} for part in info.partitions],
    }
    output = Path("eu-donor-range-manifest.json")
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result | {"partitions": [part for part in result["partitions"] if part["name"] in {
        "system", "system_ext", "product"} or part["name"].startswith("my_")],
        "all_partition_count": len(info.partitions)}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"error_type": type(error).__name__}))
        raise SystemExit(1)
