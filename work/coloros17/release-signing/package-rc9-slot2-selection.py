"""Build a reversible RC9 r4 System update for the Jazz network-selection fix."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
SOURCE = "9ad89e1d849936f051e8348d711b6d719e29789cf647611572437f62e448c1f4"
SOURCE_JAR = "e9a3972b13dc62ffa4d48e011554803f654aad02c9c9ce219eb2821cbb05759f"
COMPANIONS = {
    "system_ext": "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
    "vendor": "11f18471a7fe0fb54670a7d056ec413154e8138bc4acf6ab7766086abefe7c88",
    "odm": "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f",
    "product": "a028b62b31d38cdf4a067efe80ff0cce131d691927e49f1462ef7249a8da027d",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}
PHYSICAL = {
    "boot": "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9",
    "vendor_boot": "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c",
    "recovery": "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01",
}


def build(source, jar, updater, output):
    fs = runpy.run_path(str(HERE / "stage-rc9-exynos-telephony.py"))
    target_jar = runpy.run_path(str(HERE / "stage-rc9-slot2-selection.py"))["VERIFIED_JAR"]
    initial = runpy.run_path(str(HERE / "package-rc9-default-initial-attach.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    delivery = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    output.mkdir()
    image = output / "system.img"
    sidecar = sha256(fs["verity_metadata"](jar.read_bytes())).hexdigest()
    fs["stage"](source, jar, image, source_sha256=SOURCE, source_telephony_sha256=SOURCE_JAR,
                expected_jar=target_jar, expected_verity=sidecar)
    receipt = initial["verify_receipt"](output / "system-receipt.json", {
        "source_sha256": SOURCE, "image_bytes": fs["IMAGE_BYTES"], "jar_sha256": target_jar,
        "jar_fsverity_metadata_sha256": sidecar, "only_changed_files": [str(fs["JAR"]), str(fs["VERITY"])],
        "all_filesystem_metadata_verified": True, "standalone_hashtree_verified": True,
        "erofs_check_passed": True, "enforcing_policy_changed": False,
    })
    def validate(ranges, _positions, block):
        if block != fs["BLOCK"] or not any(a * block < fs["CORE_BYTES"] for a, _ in ranges) or not any(
                b * block > fs["CORE_BYTES"] for _, b in ranges):
            raise ValueError("Expected System and hashtree changes")

    delivery["build_pair"](
        updater, source, image, output, partition="system", label="r4-jazz-selection",
        mount_pattern=initial["MOUNTS"], expected_hashes=(SOURCE, receipt["system_sha256"]),
        image_bytes=fs["IMAGE_BYTES"], validate_delta=validate, companion_hashes=COMPANIONS,
        include_preflight=True, reproducible=True,
        guard_factory=lambda before, after: profile["guard"](
            before, after, fs["IMAGE_BYTES"], COMPANIONS, partition="system", mount_pattern=initial["MOUNTS"],
            description="RC9 r4 network selection", physical_companions=PHYSICAL),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "jar", "updater", "output"):
        parser.add_argument(key, type=Path)
    build(**vars(parser.parse_args()))
