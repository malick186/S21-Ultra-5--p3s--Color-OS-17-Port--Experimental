#!/usr/bin/env python3
"""Bind an owner-signed runtime APEX to the previously verified V4 system image."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import subprocess


RUNTIME_PATH = "system/apex/com.android.runtime.apex"
EXPECTED_DONOR = "f92cbc75018c8620dff83afc47288aa3391f0cbbb1b6578279cd51156dd257d0"
EXPECTED_PAYLOAD = "510605cef306868ccc1bedc55dd1ad168d44505590ea5db26237673d2f525ff0"
PREVIOUS_FIXTURE_APEX = "bbbc7a8068a4746cd9fb328e7d5756ea1a6bc7277342de38abf68ea7bda18204"


def digest(path):
    with path.open("rb") as content:
        return file_digest(content, "sha256").hexdigest()


def make_plan(project, signed, output, erofs_tool):
    receipt = json.loads((signed / "signed-readback.json").read_bytes())
    valid = (receipt["unsigned_filesystem_sha256"] == EXPECTED_PAYLOAD
             and receipt["donor_container_sha256"] == EXPECTED_DONOR
             and all(receipt[key] for key in ("separate_payload_and_container_keys", "avb_hashtree_verified",
                                               "apk_signature_v3_verified", "manifests_unchanged")))
    if not valid:
        raise ValueError("Owner APEX receipt does not match the verified hybrid runtime inputs")
    runtime = signed / "com.android.runtime.apex"
    current_hash = digest(runtime)
    if receipt["container_sha256"] != current_hash or current_hash == PREVIOUS_FIXTURE_APEX:
        raise ValueError("Owner APEX differs from the signed readback receipt")

    prior = json.loads((project / "policy-release/assembled-component-plan.json").read_bytes())
    system = prior["dynamic_inputs"]["system"]
    original = project / system["path"]
    if original.stat().st_size != system["bytes"] or digest(original) != system["sha256"]:
        raise ValueError("The prior assembled V4 system differs from its component receipt")
    prior_runtime = subprocess.check_output([erofs_tool, "--cat", f"--path=/{RUNTIME_PATH}", original])
    if sha256(prior_runtime).hexdigest() != PREVIOUS_FIXTURE_APEX:
        raise ValueError("The V4 filesystem does not contain the expected prior runtime APEX")

    plan = {
        "scope": "Owner-signed runtime APEX assembled into an exact host-verified V4 system image.",
        "original_system": {"path": system["path"], "sha256": system["sha256"], "bytes": system["bytes"]},
        "system": {"files": [{"target": RUNTIME_PATH, "replace": True,
                                "source": runtime.relative_to(project).as_posix(), "sha256": current_hash}]},
        "signer_identities": {"payload_key_sha256": receipt["bundled_avb_public_key_sha256"],
                              "container_certificate_sha256": receipt["container_certificate_sha256"]},
    }
    with output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(plan, indent=2) + "\n")
    print(f"Pinned the owner runtime APEX to {original.name} SHA-256 {system['sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("signed_runtime", type=Path)
    parser.add_argument("output_plan", type=Path)
    parser.add_argument("--erofs-tool", type=Path, default=Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs"))
    args = parser.parse_args()
    make_plan(args.project.resolve(), args.signed_runtime.resolve(), args.output_plan, args.erofs_tool)


if __name__ == "__main__":
    main()
