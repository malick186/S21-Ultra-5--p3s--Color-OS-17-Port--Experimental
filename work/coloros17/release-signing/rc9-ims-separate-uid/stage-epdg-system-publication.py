"""Build the IMS receiver and authenticated ePDG Binder publication update."""

import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
APKS = runpy.run_path(str(HERE / "stage-user-scope.py"))
STAGING = APKS["STAGING"]
STARTUP = STAGING["STARTUP"]
SYSTEM = STAGING["SYSTEM"]
SDK = APKS["SDK"]
BASE = {
    "system": "0c107ace5a7fe6ccf01b1dc5a0db28db1f12aa2c6dcbdb6ff443607bd5a5f3bc",
    "odm": "dcd52c8f4ec100959792671f8e85358aa3e086a191c59bcdd04d9a2cccacdca4",
}
SERVICES = Path("system/framework/services.jar")
SERVICES_SHA = "e9f533abe9381fb124dddc1c1c978ea142a56da056b9e872262a44a2f175bc9f"
SERVICES_META_SHA = "4d50283430c0c589ec2ee9bc3a277ac6c1d478e2fe795d951f4533b3810facfd"
APP_FILES = {
    "imsservice": (Path("system/priv-app/imsservice-rc9/imsservice.apk"),
                   "f2454ebf136ca642d0034f898991123d5b8bb7a2e8c57b9c9effba42572148e6"),
    "EpdgService": (Path("system/priv-app/EpdgService/EpdgService.apk"),
                    "f1a8db58e9a33bc033bae70641e899f8cf98a03b31e3efb4cbbff2cb86b26b39"),
}
CLIENT = Path("com/p3s/epdg/RoutingClient.smali")
BROKER = Path("com/p3s/epdg/RoutingService.smali")
ENDPOINT = Path("com/sec/epdg/EpdgService.smali")
FINGERPRINT = runpy.run_path(str(HERE.parent / "build-rc9-fingerprint-enrollment.py"))
DEFINITIONS = FINGERPRINT["class_definitions"]
DEX_TOOLS = runpy.run_path(str(HERE.parent / "build-rc9-exynos-incoming-call-classpath.py"))


def compile_bridge(scratch):
    source = HERE / "routing"
    javac = scratch / "classes"
    javac.mkdir()
    sources = [path.with_suffix(".java") for path in (CLIENT, BROKER)]
    subprocess.run(["javac", "--release", "8", "-cp", SDK / "android.jar", "-sourcepath", source,
                    "-d", javac, *(source / path for path in sources)], check=True)
    dex = scratch / "dex"
    dex.mkdir()
    subprocess.run([SDK / "d8", "--min-api", "34", "--lib", SDK / "android.jar", "--output", dex,
                    *(javac / path.with_suffix(".class") for path in (CLIENT, BROKER))], check=True)
    target = scratch / "bridge"
    APKS["smali"]("baksmali", "disassemble", "--sequential-labels", dex / "classes.dex", "-o", target)
    if {path.relative_to(target) for path in target.rglob("*.smali")} != {CLIENT, BROKER}:
        raise ValueError("Unexpected compiled Binder bridge classes")
    return target


def rewrite_dex(blob, scratch, edit):
    baseline = scratch / "before.dex"
    baseline.write_bytes(blob)
    tree = scratch / "before"
    smali = APKS["smali"]
    smali("baksmali", "disassemble", "--sequential-labels", baseline, "-o", tree)
    edit(tree)
    output = scratch / "after.dex"
    smali("smali", "assemble", "--api", "29", tree, "-o", output)
    check = scratch / "after"
    smali("baksmali", "disassemble", "--sequential-labels", output, "-o", check)
    files = {path.relative_to(tree) for path in tree.rglob("*.smali")}
    if {path.relative_to(check) for path in check.rglob("*.smali")} != files:
        raise ValueError("Patched DEX did not preserve the expected class inventory")
    normalize = FINGERPRINT["normalized_class"]
    changed = [path for path in sorted(files) if (tree / path).read_bytes() != (check / path).read_bytes()
               and normalize(tree / path, DEX_TOOLS) != normalize(check / path, DEX_TOOLS)]
    if changed:
        raise ValueError(f"Patched DEX did not round-trip to the intended classes: {changed[:10]}")
    return output.read_bytes()


def ims_receivers(tree):
    classes = {
        "core/RegistrationManagerHandler": (6, "com/sec/ims/extensions/ContextExt"),
        "core/sim/SimManager": (4, "com/sec/ims/extensions/ContextExt"),
        "imsservice/ImsServiceStub": (2, "android/os/UserHandle"),
    }
    for name, (reg, owner) in classes.items():
        file = tree / f"com/sec/internal/ims/{name}.smali"
        original = file.read_text()
        field = f"    sget-object v{reg}, L{owner};->ALL:Landroid/os/UserHandle;"
        pattern = re.escape(field) + r"(?:(?!\.end method)[\s\S])*?->registerReceiverAsUser\("
        matches = list(re.finditer(pattern, original))
        if len(matches) != 1:
            raise ValueError(f"Expected one all-users receiver in {name}")
        start = matches[0].start()
        replacement = ("    invoke-static {}, Landroid/os/Process;->myUserHandle()Landroid/os/UserHandle;\n\n"
                       f"    move-result-object v{reg}")
        file.write_text(original[:start] + replacement + original[start + len(field):])


def epdg_client(tree, bridge):
    path = tree / ENDPOINT
    before = path.read_text()
    pattern = (
        r'    const-string v0, "epdgService"\s+'
        r'invoke-static \{v0\}, Landroid/os/ServiceManager;->getService\(Ljava/lang/String;\)Landroid/os/IBinder;\s+'
        r'move-result-object v1\s+if-nez v1, :cond_2\s+'
        r'(iget-object p0, p0, Lcom/sec/epdg/EpdgService;->mBinder:Lcom/sec/epdg/IEpdgManager\$Stub;)\s+'
        r'invoke-static \{v0, p0\}, Landroid/os/ServiceManager;->addService\(Ljava/lang/String;Landroid/os/IBinder;\)V\s+'
        r':cond_2\s+return-void'
    )
    after, total = re.subn(pattern, r"    \1\n\n"
                          r"    invoke-static {p0}, Lcom/p3s/epdg/RoutingClient;->publishEpdg(Landroid/os/IBinder;)V"
                          "\n\n    return-void", before)
    if total != 1 or before.count("->addService(Ljava/lang/String;Landroid/os/IBinder;)V") != 1:
        raise ValueError("Did not find the sole ePDG service publication call")
    path.write_text(after)
    shutil.copyfile(bridge / CLIENT, tree / CLIENT)


def patch_services(root, bridge, scratch, services_sha=SERVICES_SHA, meta_sha=SERVICES_META_SHA):
    original = root / SERVICES
    meta = SERVICES.with_suffix(".jar.fsv_meta")
    if SYSTEM["digest"](original) != services_sha or SYSTEM["digest"](root / meta) != meta_sha:
        raise ValueError("Unexpected services.jar baseline")
    if SYSTEM["verity_metadata"](original.read_bytes()) != (root / meta).read_bytes():
        raise ValueError("Original services.jar fs-verity data did not reproduce")
    required = {path.as_posix().encode() for path in (CLIENT, BROKER)}
    target = scratch / "services.jar"
    with ZipFile(original) as jar:
        dex, = (name for name in jar.namelist() if re.fullmatch(r"classes\d*\.dex", name)
                and required <= set(DEFINITIONS(jar.read(name))))

        def replace(tree):
            for path in (CLIENT, BROKER):
                shutil.copyfile(bridge / path, tree / path)

        updated = rewrite_dex(jar.read(dex), scratch, replace)
        with ZipFile(target, "x") as out:
            for entry in jar.infolist():
                out.writestr(entry, updated if entry.filename == dex else jar.read(entry))
    with ZipFile(original) as before, ZipFile(target) as after:
        if (before.namelist() != after.namelist() or after.testzip() or any(
            after.read(name) != (updated if name == dex else before.read(name)) for name in before.namelist()
        )):
            raise ValueError("A services.jar entry changed outside the routing DEX")
    payload = target.read_bytes()
    return {SERVICES: payload, meta: SYSTEM["verity_metadata"](payload)}


def verify_policy(compiled):
    STARTUP["verify_attach_policy"](compiled)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    epdg = "u:r:p3s_samsung_epdg:s0:c130,c257,c512,c768"
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    system = "u:r:system_server:s0"
    endpoint = "u:object_r:p3s_epdg_service:s0"
    route = "u:object_r:p3s_epdg_routing_service:s0"
    cases = (
        ("system-publish", system, endpoint, "service_manager", "add", "allowed"),
        ("epdg-direct-publish", epdg, endpoint, "service_manager", "add", "denied"),
        ("ims-discover-epdg", ims, endpoint, "service_manager", "find", "allowed"),
        ("epdg-find-bridge", epdg, route, "service_manager", "find", "allowed"),
        ("epdg-transfer-endpoint", epdg, system, "binder", "transfer", "allowed"),
        ("system-read-descriptor", system, epdg, "binder", "call", "allowed"),
    )
    query = "".join("permit\t" + "\t".join(case[:-1]) + "\n" for case in cases)
    result = subprocess.run([checker, compiled], input=query, text=True, capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {case[0]: case[-1] for case in cases}:
        raise ValueError(f"Unexpected ePDG Binder policy:\n{result}")
    print(result, end="", flush=True)


def stage_system(release, source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-epdg-publication-") as folder:
        scratch = Path(folder)
        bridge = compile_bridge(scratch)
        with ZipFile(release / "offline/dependencies/framework/EpdgManager.jar") as interface:
            if b"com.sec.epdg.IEpdgManager\0" not in interface.read("classes.dex"):
                raise ValueError("The installed Samsung ePDG contract does not contain the pinned descriptor")

        def replace(root):
            result = {}
            for app, (path, digest) in APP_FILES.items():
                app_work = scratch / app
                app_work.mkdir()
                edit = ims_receivers if app == "imsservice" else lambda tree: epdg_client(tree, bridge)
                result[path] = APKS["patch_apk"](app, root / path, digest, app_work,
                                                lambda blob, stage: rewrite_dex(blob, stage, edit))
            services = scratch / "services"
            services.mkdir()
            return result | patch_services(root, bridge, services)

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=BASE["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    output = release / "epdg-system-publication-images"
    output.mkdir(exist_ok=True)
    sources = {"system": release / "carrier-api-images/system.img", "odm": release / "service-start-images/odm.img"}
    if phase == "system":
        stage_system(release, sources[phase], output)
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "epdg-system-publication.cil", output, verify_policy)
    elif phase == "package":
        STAGING["package"](release, sources, output, BASE, "epdg-system-publication")
    else:
        raise ValueError(f"Unknown phase {phase}")
