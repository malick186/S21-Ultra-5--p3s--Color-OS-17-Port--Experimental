#!/usr/bin/env python3
"""Execute the exact RC6 vendor BoringSSL probes with RC6 libraries in qemu-user."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parent.parent
VENDOR = Path('/mnt/d/Codex-ROM/p3s/work-rc6/vendor/vendor.img')
VNDK = ROOT / 'validation/vintf-vndk30/vndk30-payload.img'
RUNTIME = ROOT / 'runtime-fix/owner-apex/apex_payload.img'
DUMP = '/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs'
QEMU = ROOT / 'runtime-fix/qemu/usr/bin'


def file(image, path, is_erofs):
    command = [DUMP, '--cat', f'--path={path}', image] if is_erofs else ['debugfs', '-R', f'cat {path}', image]
    data = subprocess.check_output(command, stderr=subprocess.PIPE)
    if not data.startswith(b'\x7fELF'):
        raise ValueError(f'Expected an ELF at {image}:{path}')
    return data


def test(scratch, bits, program, interp, abi_dir):
    module_dir = scratch / abi_dir
    module_dir.mkdir()
    providers = {}
    for library in ('libcrypto.so', 'libc++.so'):
        providers[library] = file(VNDK, f'/{abi_dir}/{library}', False)
    for library in ('libc.so', 'libm.so', 'libdl.so'):
        providers[library] = file(RUNTIME, f'/{abi_dir}/bionic/{library}', True)
    for library, elf in providers.items():
        (module_dir / library).write_bytes(elf)
    linker = scratch / interp
    linker.write_bytes(file(RUNTIME, f'/bin/{interp}', True))
    linker.chmod(0o755)
    name = f'boringssl_self_test{bits}'
    executable = scratch / name
    executable.write_bytes(file(VENDOR, f'/bin/{name}', False))
    executable.chmod(0o755)
    command = [QEMU / program, '-E', f'LD_LIBRARY_PATH={module_dir}', linker, executable]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    return {'status': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr,
            'exact_executable_sha256': sha256(executable.read_bytes()).hexdigest(),
            'signed_runtime_linker_sha256': sha256(linker.read_bytes()).hexdigest(),
            'explicit_library_sha256': {name: sha256(contents).hexdigest() for name, contents in providers.items()}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='rc7-boringssl-selftest-') as temp:
        folder = Path(temp)
        report = {'scope': 'User-mode ARM emulation with explicit library paths',
                  'vendor': {32: test(folder, 32, 'qemu-arm', 'linker', 'lib'),
                             64: test(folder, 64, 'qemu-aarch64', 'linker64', 'lib64')}}
    print(json.dumps(report, indent=2))
    if any(item['status'] != 0 for item in report['vendor'].values()):
        raise SystemExit(1)
