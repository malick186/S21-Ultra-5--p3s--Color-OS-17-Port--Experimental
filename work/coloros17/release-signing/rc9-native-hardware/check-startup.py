"""Check the hardware service's dependencies and access against the packaged images."""

from pathlib import Path
import subprocess
import sys
import tempfile


def check(images):
    commands = "sh flock cat rm grep sleep getenforce cmd timeout dumpsys getevent app_process64 toybox".split()
    files = [f"bin/{name}" for name in commands] + [
        "etc/init/p3s-native-hardware.rc", "etc/p3s-native-wake.sh", "etc/p3s-native-wake",
        "framework/p3s-native-wake.jar", "framework/services.jar", "framework/services.jar.fsv_meta",
    ]
    for name in files:
        subprocess.run(["dump.erofs", f"--path=/system/{name}", images / "system.img"],
                       check=True, stdout=subprocess.DEVNULL)
    query = Path(__file__).resolve().parents[2] / "policy-release/runtime-audit/query-policy"
    wake = "p3s_hw_wake"
    rows = []

    def expect(source, target, klass, rights, result="allowed"):
        for right in rights.split():
            rows.append((source, target, klass, right, result))

    expect("init", wake, "process", "transition")
    expect(wake, "shell_exec", "file", "entrypoint")
    expect(wake, "zygote_exec", "file", "execute_no_trans")
    expect(wake, "toolbox_exec", "file", "execute_no_trans")
    expect(wake, "p3s_hw_wake_state", "dir", "write search add_name")
    expect(wake, "p3s_hw_wake_state", "file", "create lock")
    expect(wake, "sysfs_ss_writable", "file", "open read write")
    expect(wake, "sysfs_sec", "file", "open read write")
    expect(wake, "p3s_hw_touch_info", "file", "open read watch")
    expect(wake, "p3s_hw_touch_info", "file", "write setattr", "denied")
    expect(wake, "sysfs", "file", "read write", "denied")
    expect(wake, "system_server", "binder", "call")
    expect("system_server", wake, "fifo_file", "getattr read write")
    expect(wake, "apex_info_file", "file", "open getattr read")
    for service in ("display", "settings", "fingerprint", "power", "window"):
        expect(wake, service + "_service", "service_manager", "find")
    expect("hal_sensors_default", "system_server_tmpfs", "file", "read write map")
    with tempfile.TemporaryDirectory() as tmp:
        policy = Path(tmp) / "policy"
        with policy.open("wb") as f:
            subprocess.run(["debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", images / "odm.img"],
                           stdout=f, check=True)
        queries = []
        for index, (source, target, klass, right, _) in enumerate(rows):
            role = "r" if klass in {"process", "binder", "fifo_file"} else "object_r"
            queries.append(f"permit\t{index}\tu:r:{source}:s0\tu:{role}:{target}:s0\t{klass}\t{right}\n")
        result = subprocess.run([query, policy], input="".join(queries), text=True, capture_output=True, check=True)
        found = dict(line.split("\t")[:2] for line in result.stdout.splitlines())
        for index, row in enumerate(rows):
            if found.get(str(index)) != row[-1]:
                raise ValueError(f"Policy mismatch for {row}: {found.get(str(index))}")
    print(f"Verified {len(files)} image paths and {len(rows)} SELinux decisions from the final images.")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
