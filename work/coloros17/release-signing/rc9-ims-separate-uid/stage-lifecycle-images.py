"""Assemble the pinned RC9 System and ODM IMS trial images without touching the handset."""

import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
TOOLS = Path("/opt/codex-rom/p3s-codec-sdk")
DONOR = Path("/opt/codex-rom/monsterrom-p3s/source/out/target/p3s/work_dir/system/system")
SYSTEM = runpy.run_path(str(SCRIPTS / "stage-rc9-exynos-telephony.py"))
BASE_SYSTEM = "2d05287d9b5e7fb79c42ec86556c3d3d3cf91abb31e283ee711f843ac2cf5c9d"
BASE_ODM = "e632db0a5fab5aabca29fc0061efb611b5df387f5f1a3c91544653c34b0b25cb"
TELEPHONY = "5d94dd457420078c7fe6faeeb11f964b45432707acfb83be6fc69328e6a9c384"


def permission_catalog(framework):
    dump = subprocess.check_output([TOOLS / "aapt2", "dump", "xmltree", "--file",
                                    "AndroidManifest.xml", framework], text=True)
    known = set()
    for declaration in re.split(r"(?m)^ +E: ", dump)[1:]:
        if not declaration.startswith("permission "):
            continue
        name = re.search(r'A: [^\s]*:name[^=]*="([^"]+)"', declaration)
        prot = re.search(r"A: [^\s]*:protectionLevel[^=]*=(?:\(type \w+\))?0x([0-9a-f]+)", declaration)
        if name and prot and int(prot[1], 16) & 0x10:
            known.add(name[1])
    if len(known) < 50:
        raise ValueError(f"Android privileged permission catalog unexpectedly small: {len(known)}")
    return known


def prepare_permissions(packages, framework):
    known = permission_catalog(framework)
    output = ET.Element("permissions")
    for package, (apk, donor_file) in packages.items():
        requested = subprocess.check_output([TOOLS / "aapt2", "dump", "permissions", apk], text=True)
        if f"package: {package}\n" not in requested:
            raise ValueError(f"Unexpected APK identity: {apk}")
        catalog = set(re.findall(r"uses-permission: name='([^']+)'", requested))
        grant = set()
        for e in ET.parse(donor_file).getroot().findall("privapp-permissions"):
            if e.get("package") == package:
                grant |= {child.get("name") for child in e.findall("permission")}
        if not grant:
            raise ValueError(f"The donor allowlist is missing {package}")
        node = ET.SubElement(output, "privapp-permissions", package=package)
        for name in sorted(catalog & (known | grant)):
            ET.SubElement(node, "permission" if name in grant else "deny-permission", name=name)
    ET.indent(output)
    return ET.tostring(output, encoding="utf-8", xml_declaration=True) + b"\n"


def system(release, output):
    routing = release / "additive-routing"
    deps = release / "offline/dependencies"
    stock = release / "eris-image-offline/system.img"
    packages = {
        "com.sec.epdg": (routing / "apks/EpdgService-lifecycle-offline.apk",
                         DONOR / "etc/permissions/privapp-permissions-com.sec.epdg.xml"),
        "com.sec.imsservice": (routing / "apks/imsservice-separate-uid-offline.apk",
                               DONOR / "etc/permissions/privapp-permissions-com.sec.imsservice.phone.xml"),
    }
    framework = Path("system/framework")
    selinux = Path("system/etc/selinux")
    additions = {}
    metadata = {}
    for folder, (apk, _) in zip(("EpdgService", "imsservice"), packages.values(), strict=True):
        dest = Path("system/priv-app") / folder
        additions[dest] = None
        additions[dest / (folder + ".apk")] = apk.read_bytes()
    additions[Path("system/bin/p3s_epdg")] = None
    for src, dest, label in (
        ("p3s-epdg-lifecycle-worker", "p3s-epdg-rule-worker", "p3s_epdg_worker_exec"),
        ("read-tc-ownership-lifecycle", "p3s_epdg/read-tc-ownership", "p3s_epdg_worker_tool"),
        ("../eris-linker-test/rc9-tc", "p3s_epdg/tc", "p3s_epdg_worker_tool"),
        ("../eris-linker-test/rc9-xtables", "p3s_epdg/ip6tables", "p3s_epdg_worker_tool"),
    ):
        path = Path("system/bin") / dest
        additions[path] = (routing / src).read_bytes()
        metadata[path] = (0o755, f"u:object_r:{label}:s0\0".encode())
    additions[Path("system/etc/init/p3s-epdg-rule-worker.rc")] = (HERE / "epdg-rule-worker.rc").read_bytes()
    for source in deps.rglob("*"):
        if source.is_file():
            additions[Path("system") / source.relative_to(deps)] = source.read_bytes()
    verity = routing / "services-ims-lifecycle.jar.fsv_meta"
    jar = routing / "services-ims-lifecycle.jar"
    if SYSTEM["verity_metadata"](jar.read_bytes()) != verity.read_bytes():
        raise ValueError("Invalid SystemServer fs-verity sidecar")

    def replace(before):
        paths = {
            framework / "services.jar": jar.read_bytes(),
            framework / "services.jar.fsv_meta": verity.read_bytes(),
            Path("system/etc/init/p3s-eris.rc"): (HERE / "eris-staged.rc").read_bytes(),
        }
        for existing, extension in (("plat_file_contexts", "epdg-rule-worker-file-contexts"),
                                     ("plat_seapp_contexts", "seapp_contexts"),
                                     ("plat_service_contexts", "service_contexts")):
            rel = selinux / existing
            contents = (before / rel).read_bytes().rstrip(b"\n") + b"\n"
            extra = (HERE / extension).read_bytes()
            keys = {line.split()[0] for line in contents.splitlines()
                    if line.strip() and not line.lstrip().startswith(b"#")}
            if existing != "plat_seapp_contexts" and any(line.split()[0] in keys for line in extra.splitlines()):
                raise ValueError(f"Conflicting SELinux mapping in {existing}")
            paths[rel] = contents + extra.rstrip(b"\r\n") + b"\n"
        rel = selinux / "plat_mac_permissions.xml"
        old = (before / rel).read_bytes()
        fragment = ET.parse(release / "epdg-trace/mac_permissions-addition.xml").getroot()
        signer, = fragment.findall("signer")
        if signer.get("signature").encode() in old or old.count(b"</policy>") != 1:
            raise ValueError("Conflicting ePDG APK signing policy")
        paths[rel] = old.replace(b"</policy>", ET.tostring(signer) + b"\n</policy>")
        ET.fromstring(paths[rel])
        additions[Path("system/etc/permissions/privapp-permissions-rc9-samsung-ims.xml")] = (
            prepare_permissions(packages, before / framework / "framework-res.apk"))
        for path in list(additions):
            current = before / path
            if current.is_file() and current.read_bytes() == additions[path]:
                additions.pop(path)
            elif current.exists():
                raise ValueError(f"Candidate would overwrite an unexpected existing path: {path}")
        return paths

    SYSTEM["stage"](stock, None, output / "system.img", prepare_replacements=replace,
                    additions=additions, addition_metadata=metadata, source_sha256=BASE_SYSTEM,
                    source_telephony_sha256=TELEPHONY)


def odm(release, output):
    base = release.parent / "SM-G998B-RC9-r4-native-hardware/native-v2/odm.img"
    if SYSTEM["digest"](base) != BASE_ODM:
        raise ValueError("ODM does not match the installed rollback baseline")
    helpers = runpy.run_path(str(SCRIPTS / "build-rc9-a2dp-fmq-odm.py"))
    ext, stage, audio = (helpers[k] for k in ("EXT4", "STAGE", "AUDIO"))
    core, size, _ = ext["RC5"]["odm"]
    original = base.read_bytes()
    if len(original) != size:
        raise ValueError("Wrong ODM partition size")
    with tempfile.TemporaryDirectory(prefix="rc9-ims-trial-odm-") as work:
        tmp = Path(work)
        before, after = tmp / "before.img", tmp / "odm.img"
        before.write_bytes(original[:core])
        avb, builder, salt = ext["tail_descriptor"](stage["AVBTOOL"], before, original[core:], "odm")
        base_cil = stage["cat"](before, "/etc/selinux/odm_sepolicy.cil")
        policy = (release / "additive-routing/rc9-eris-socket-v2.cil").read_bytes()
        if not policy.startswith(base_cil.rstrip()):
            raise ValueError("Existing IMS policy does not preserve the installed ODM input")
        cil = tmp / "ims.cil"
        cil.write_bytes(policy.rstrip() + b"\n" + (HERE / "epdg-rule-worker.cil").read_bytes()
                        + b"\n" + (HERE / "eris-network.cil").read_bytes())
        pins = [(d, audio["WORKSPACE"] / p) for d, p in
                (line.split(maxsplit=1) for line in audio["INPUT_PINS"].read_text().splitlines())]
        for digest, path in pins:
            audio["check_digest"](path, digest)
        strict = audio["compile_policy"](pins[0][1], [path for _, path in pins[1:-1]], cil)
        subprocess.run([SCRIPTS.parent / "policy-release/check-release-policy", strict,
                        "--require-enforcing"], check=True)
        shutil.copyfile(before, after)
        updates = {"odm_sepolicy.cil": cil, "precompiled_sepolicy": strict}
        edits, _ = ext["install"](after, before, updates, "odm", tmp,
                                 expected_hashes={key: SYSTEM["digest"](path) for key, path in updates.items()})
        stage["audit_tree"](before, after, edits, tmp)
        subprocess.run(["e2fsck", "-fn", after], check=True)
        _, new_core, tail = ext["AVB_BUILD"]["make_hashtree_tail"](avb, builder, after, "odm", salt)
        if new_core != core or len(tail) != size - core:
            raise ValueError("ODM hashtree geometry changed")
        with after.open("ab") as file:
            file.write(tail)
        subprocess.run([sys.executable, stage["AVBTOOL"], "verify_image", "--image", after], check=True)
        with after.open("rb") as source, (output / "odm.img").open("xb") as dest:
            shutil.copyfileobj(source, dest)
        print(SYSTEM["digest"](after), flush=True)


if __name__ == "__main__":
    part, release_arg, output_arg = sys.argv[1:]
    out = Path(output_arg)
    out.mkdir(parents=True, exist_ok=True)
    {"system": system, "odm": odm}[part](Path(release_arg), out)
