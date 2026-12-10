"""Keep IMS call teardown working when Samsung video accounting is absent."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / "stage-ims-call-control.py"))
IMSD, EPDG, SYSTEM = (PREVIOUS[name] for name in ("IMSD", "EPDG", "SYSTEM"))
SYSTEM_SHA = "63e16211bd91b7be025e9830bf04426541b4cdf508912a3096e3f063cd596c4a"
APK_SHA = "a852b247827da999c0c636d7ac55b9a8e27087d1b91079ca3e5f2fe6b3b87282"
STEM = "network-accounting"
WRAPPER = Path("com/sec/internal/ims/servicemodules/volte2/NetworkManagementServiceExt.smali")
SIGNATURES = {
    "getNetworkStatsVideoCall": "J",
    "startNetworkStatsOnPorts": "V",
    "stopNetworkStatsOnPorts": "V",
}


def edit(tree):
    path = tree / WRAPPER
    code = path.read_text()
    for name, return_type in SIGNATURES.items():
        binder = f"Landroid/os/INetworkManagementService;->{name}(Ljava/lang/String;II){return_type}"
        invoke = f"    invoke-interface {{v0, p0, p1, p2}}, {binder}\n"
        method, = re.finditer(r"(?ms)^\.method public static " + name + r"\([^\n]+\n.*?^\.end method$", code)
        body = method[0]
        fallback, = re.findall(r"(?m)^    (:\w+)\n    (?:const-wide/16 p0, 0x0\n\n    )?return-(?:wide p0|void)$", body)
        if body.count(invoke) != 1 or code.count(binder) != 1 or ".catch" in body:
            raise ValueError(f"Unexpected Samsung network accounting bytecode for {name}")
        # Catch only the missing optional method. Preserve the original zero/no-op
        # fallback, and leave Binder and every real transport error unchanged.
        call = ("    :try_start_accounting\n" + invoke + "    :try_end_accounting\n"
                "    .catch Ljava/lang/NoSuchMethodError; {:try_start_accounting .. :try_end_accounting} :absent\n")
        revised = body.replace(invoke, call).replace(
            ".end method", f"\n    :absent\n    move-exception v0\n    goto {fallback}\n.end method")
        code = code[:method.start()] + revised + code[method.end():]
    path.write_text(code)


def stage(source, output):
    with tempfile.TemporaryDirectory(prefix="p3s-ims-network-accounting-") as directory:
        scratch = Path(directory)

        def replace(root):
            apk = EPDG["APKS"]["patch_apk"](
                "imsservice", root / IMSD["IMS"], APK_SHA, scratch,
                lambda blob, path: EPDG["rewrite_dex"](blob, path, edit),
                permission="android.permission.READ_PRECISE_PHONE_STATE",
            )
            return {IMSD["IMS"]: apk}

        SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                        source_sha256=SYSTEM_SHA,
                        source_telephony_sha256=IMSD["STARTUP"]["BASE"]["TELEPHONY"])


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    source = release / "call-profile-images" / "system.img"
    output = release / (STEM + "-images")
    if phase == "system":
        output.mkdir(exist_ok=True)
        stage(source, output)
    elif phase == "package":
        PREVIOUS["package"](release, source, output, stem=STEM, baseline=SYSTEM_SHA)
    else:
        raise ValueError(f"Unknown phase {phase}")
