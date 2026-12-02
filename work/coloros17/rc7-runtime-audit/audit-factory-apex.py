#!/usr/bin/env python3
"""Read every factory APEX manifest and its payload alignment from the RC6 images."""

from collections import Counter
from hashlib import sha1, sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile


ROOT = Path(__file__).resolve().parent.parent
DUMP = Path('/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs')
AVB = DUMP.with_name('avbtool')
BOOTSTRAP = {'com.android.runtime', 'com.android.tzdata', 'com.android.i18n',
             'com.android.vndk.v30', 'com.android.virt'}
IMAGES = {
    'system': (ROOT / 'runtime-fix/owner-system/system.host-fixture.erofs', '/system/apex', 'erofs'),
    'system_ext': (ROOT / 'policy-release/fixtures/system_ext.host-fixture.erofs', '/apex', 'erofs'),
    'product': (ROOT / 'firmware/donor-eu203/core-images/product.img', '/apex', 'erofs'),
    'vendor': (Path('/mnt/d/Codex-ROM/p3s/work-rc6/vendor/vendor.img'), '/apex', 'ext4'),
    'odm': (Path('/mnt/d/Codex-ROM/p3s/work-rc6/odm/odm.img'), '/apex', 'ext4'),
}


def varint(stream):
    total = 0
    for shift in range(0, 70, 7):
        byte = stream.read(1)
        if not byte:
            raise ValueError('Truncated protobuf integer')
        total |= (byte[0] & 127) << shift
        if byte[0] < 128:
            return total
    raise ValueError('Oversize protobuf integer')


def decode(data):
    fields = {}
    stream = BytesIO(data)
    while stream.tell() < len(data):
        tag = varint(stream)
        index, wire = divmod(tag, 8)
        if not index or wire not in (0, 2):
            raise ValueError(f'Unsupported manifest tag {tag}')
        if wire == 0:
            value = varint(stream)
        else:
            length = varint(stream)
            value = stream.read(length)
            if len(value) != length:
                raise ValueError('Truncated manifest field')
        fields.setdefault(index, []).append(value)
    return fields


def scalar(fields, tag, default):
    return fields.get(tag, [default])[-1]


def entries(image, root, fs):
    cmd = [DUMP, '--ls', f'--path={root}', image] if fs == 'erofs' else ['debugfs', '-R', f'ls -l {root}', image]
    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    output = result.stdout.splitlines()
    if fs == 'ext4' and 'File not found by ext2_lookup' in result.stderr:
        return []
    names = [line.split()[-1] for line in output if re.search(r'[^ /]+\.(?:apex|capex)$', line)]
    if len(set(names)) != len(names):
        raise ValueError(f'Duplicate file listing from {image}')
    return names


def contents(image, path, fs):
    cmd = [DUMP, '--cat', f'--path={path}', image] if fs == 'erofs' else ['debugfs', '-R', f'cat {path}', image]
    result = subprocess.run(cmd, check=True, capture_output=True)
    if not result.stdout.startswith(b'PK\x03\x04'):
        raise ValueError(f'Malformed APEX container or read failure for {path}')
    return result.stdout


def inspect_bootstrap(name, data, manifest, pubkey, filesystem):
    with TemporaryDirectory(prefix='rc7-bootstrap-apex-') as temp:
        image = Path(temp) / 'apex_payload.img'
        image.write_bytes(data)
        if filesystem == 'erofs':
            inner = [DUMP, '--cat', '--path=/apex_manifest.pb', image]
        elif filesystem == 'ext4':
            inner = ['debugfs', '-R', 'cat /apex_manifest.pb', image]
        else:
            raise ValueError(f'Unsupported bootstrap filesystem {filesystem}')
        inner_manifest = subprocess.check_output(inner, stderr=subprocess.PIPE)
        info = subprocess.check_output([AVB, 'info_image', '--image', image], text=True)
        if decode(inner_manifest) != decode(manifest):
            raise ValueError(f'{name} inner manifest differs from the outer container ({sha256(inner_manifest).hexdigest()})')
        derived = re.search(r'^Public key \(sha1\):\s+([a-f0-9]{40})$', info, re.M)
        if not derived or derived[1] != sha1(pubkey).hexdigest():
            raise ValueError(f'{name} AVB key differs from the outer apex_pubkey')
        status = subprocess.run([AVB, 'verify_image', '--image', image], capture_output=True, text=True, check=True)
        return {'inner_manifest_matches': True, 'vbmeta_public_key_matches_apex_pubkey': True,
                'avb_hashtree_readback': status.stdout.splitlines()}


def inspect(data, partition, path):
    with ZipFile(BytesIO(data)) as archive:
        if len(set(archive.namelist())) != len(archive.infolist()):
            raise ValueError(f'Duplicate ZIP member {partition}:{path}')
        manifest = archive.read('apex_manifest.pb')
        fields = decode(manifest)
        pubkey = archive.read('apex_pubkey')
        record = {
            'partition': partition,
            'path': path,
            'name': scalar(fields, 1, b'').decode(),
            'version': scalar(fields, 2, 0),
            'vendor_bootstrap': bool(scalar(fields, 15, 0)),
            'bootstrap': bool(scalar(fields, 16, 0)),
            'shared_libs': bool(scalar(fields, 11, 0)),
            'capex': 'original_apex' in archive.namelist(),
            'file_sha256': sha256(data).hexdigest(),
            'manifest_sha256': sha256(manifest).hexdigest(),
            'public_key_sha256': sha256(pubkey).hexdigest(),
        }
        if 'apex_payload.img' in archive.namelist():
            payload = archive.getinfo('apex_payload.img')
            item_header = data[payload.header_offset:payload.header_offset + 30]
            name_len, extra_len = struct.unpack_from('<HH', item_header, 26)
            start = payload.header_offset + 30 + name_len + extra_len
            if payload.compress_type != ZIP_STORED or start % 4096:
                raise ValueError(f'Invalid stored payload alignment for {partition}:{path}')
            record['apex_payload_offset'] = start
            record['apex_payload_bytes'] = payload.file_size
            if data[start + 1024:start + 1028] == bytes.fromhex('e2e1f5e0'):
                flags = struct.unpack_from('<I', data, start + 1024 + 80)[0]
                record['payload_filesystem'] = 'erofs'
                record['payload_erofs_incompat_flags'] = hex(flags)
            elif data[start + 1080:start + 1082] == bytes.fromhex('53ef'):
                record['payload_filesystem'] = 'ext4'
            else:
                record['payload_filesystem'] = 'unidentified'
            if record['bootstrap'] or record['vendor_bootstrap'] or record['name'] in BOOTSTRAP:
                record['bootstrap_verification'] = inspect_bootstrap(
                    record['name'], archive.read(payload), manifest, pubkey, record['payload_filesystem'])
        if not record['name'] or not record['version']:
            raise ValueError(f'Missing required manifest identity for {partition}:{path}')
        return record


def collect():
    modules = []
    for partition, (image, root, fs) in IMAGES.items():
        for name in entries(image, root, fs):
            path = f'{root}/{name}'
            modules.append(inspect(contents(image, path, fs), partition, path))
    occurrences = Counter(item['name'] for item in modules)
    boot = [item for item in modules if item['bootstrap'] or item['vendor_bootstrap']
            or item['name'] in BOOTSTRAP]
    return {'scope': 'Offline RC6 factory containers, manifest fields and stored payload headers',
            'count': len(modules), 'duplicate_module_names': [k for k, count in occurrences.items() if count > 1],
            'bootstrap_module_candidates': [m['name'] for m in boot],
            'compressed_bootstrap_candidates': [m['name'] for m in boot if m['capex']], 'modules': modules}


if __name__ == '__main__':
    print(json.dumps(collect(), indent=2))
