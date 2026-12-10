"""Stage the matching Samsung IPsec daemon without replacing the SIP engine."""

import runpy
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
MODEM = runpy.run_path(str(HERE / "stage-ims-modem-channel.py"))
SYSTEM, STARTUP = MODEM["SYSTEM"], MODEM["STARTUP"]
BASE = {
    "system": "4b60c8601c6a303a5baf84b32fc96468ba5d4963b23816454b662398fb5481f3",
    "odm": "d15203d70113e62f1ab2e7c264358f53b7fe5f3e9a78910c99c70ce12336bd6c",
}
DAEMON_SHA = "8a155e0e5a07b3fee22555079ac07ef844f30070a4e9ae663ce45f517c53b7d2"
ENGINE_SHA = "4332bb29481db7f67d0c369d65a15592be53afc0201604189fa620827c0161fe"
APK_SHA = "9dda7f585ad1b9ffa62a4e16daf1255de9b405eecb4c02bce4f4746636e6ae10"
STEM = "samsung-imsd-p3im"
LEVEL = "s0:c154,c257,c512,c768"
IMS = Path("system/priv-app/imsservice-rc9-listener/imsservice.apk")
DAEMON = Path("system/bin/imsd")
INIT = Path("system/etc/init/imsd.rc")
CONTEXTS = Path("system/etc/selinux/plat_file_contexts")
ENGINE = Path("system/lib64/libsec-ims.so")


def socket_literal(blob, offset, old, new):
    if len(old) != len(new) or blob[offset:offset + len(old)] != old or blob[offset + len(old)] != 0:
        raise ValueError("Unexpected Samsung socket literal")
    return blob[:offset] + new + blob[offset + len(old):]


def stage_system(source, output, daemon, apk):
    if SYSTEM["digest"](daemon) != DAEMON_SHA or SYSTEM["digest"](apk) != APK_SHA:
        raise ValueError("Unexpected Samsung daemon or tested IMS APK")
    init = (HERE / "imsd-rc9.rc").read_bytes()
    if f"seclabel u:r:imsd:{LEVEL}".encode() not in init:
        raise ValueError("The daemon must stay in this handset's existing IMS category range")
    additions = {DAEMON: socket_literal(daemon.read_bytes(), 0x17F2, b"imsd", b"p3im"), INIT: init}

    def replace(root):
        engine = root / ENGINE
        if SYSTEM["digest"](engine) != ENGINE_SHA or SYSTEM["digest"](root / IMS) != MODEM["APK_SHA"]:
            raise ValueError("System lacks the matching Samsung engine or IMS baseline")
        contexts = (root / CONTEXTS).read_bytes()
        mappings = ("/system/bin/imsd u:object_r:imsd_exec:s0\n"
                    f"/dev/socket/p3im u:object_r:p3s_imsd_socket:{LEVEL}\n").encode()
        targets = {line.split()[0] for line in mappings.splitlines()}
        if any(line.split()[0] in targets for line in contexts.splitlines() if line.strip()):
            raise ValueError("Unexpected existing IMS daemon label")
        return {IMS: apk.read_bytes(), CONTEXTS: contexts.rstrip(b"\n") + b"\n" + mappings,
                ENGINE: socket_literal(engine.read_bytes(), 0x1AEAC4, b"/dev/socket/imsd", b"/dev/socket/p3im")}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    additions=additions, addition_metadata={DAEMON: (0o755, b"u:object_r:imsd_exec:s0\0")},
                    source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    MODEM["verify_policy"](compiled)
    ims = f"u:r:p3s_samsung_ims:{LEVEL}"
    daemon = f"u:r:imsd:{LEVEL}"
    endpoint = f"u:object_r:p3s_imsd_socket:{LEVEL}"
    other_ims = "u:r:p3s_samsung_ims:s0:c1,c256,c512,c768"
    checks = (
        ("init-daemon-transition", "u:r:init:s0", daemon, "process", "transition", "allowed"),
        ("daemon-entrypoint", daemon, "u:object_r:imsd_exec:s0", "file", "entrypoint", "allowed"),
        ("daemon-xfrm", daemon, daemon, "netlink_xfrm_socket", "create", "allowed"),
        ("daemon-net-admin", daemon, daemon, "capability", "net_admin", "allowed"),
        ("ims-xfrm", ims, ims, "netlink_xfrm_socket", "create", "denied"),
        ("ims-endpoint", ims, endpoint, "sock_file", "write", "allowed"),
        ("ims-connect-daemon", ims, daemon, "unix_stream_socket", "connectto", "allowed"),
        ("ims-wrong-category-endpoint", other_ims, endpoint, "sock_file", "write", "denied"),
        ("ims-wrong-category-daemon", other_ims, daemon, "unix_stream_socket", "connectto", "denied"),
        ("system-app-endpoint", "u:r:system_app:s0", endpoint, "sock_file", "write", "denied"),
        ("shell-endpoint", "u:r:shell:s0", endpoint, "sock_file", "write", "denied"),
        ("untrusted-endpoint", "u:r:untrusted_app:s0:c1,c256,c512,c768", endpoint,
         "sock_file", "write", "denied"),
    )
    query = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in checks)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {row[0]: row[-1] for row in checks}:
        raise ValueError(f"Unexpected IMS daemon SELinux policy:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, release_arg, *paths = sys.argv[1:]
    release = Path(release_arg)
    source = release / "modem-channel-images"
    output = release / f"{STEM}-images"
    output.mkdir(exist_ok=True)
    if phase == "system":
        stage_system(source / "system.img", output, *map(Path, paths))
    elif phase == "odm":
        STARTUP["build_odm"](source / "odm.img", BASE["odm"], HERE / "imsd-rc9.cil", output, verify_policy)
    elif phase == "package":
        MODEM["SIM"]["EPDG"]["STAGING"]["package"](release, {k: source / f"{k}.img" for k in BASE}, output, BASE, STEM)
    else:
        raise ValueError(f"Unknown stage {phase}")
