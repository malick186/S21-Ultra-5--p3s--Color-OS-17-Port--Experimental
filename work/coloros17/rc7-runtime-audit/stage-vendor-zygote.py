#!/usr/bin/env python3
"""Rebuild the RC6 Vendor image with the supported 64-bit framework zygote."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import tempfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parent.parent
EXT = runpy.run_path(str(ROOT / 'rc6-odm/stage-rc6-ext4.py'))
RUN = EXT['run']
GEOMETRY = EXT['filesystem_geometry']
DIGEST = EXT['EXT4']['digest']
AVB = Path('/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/avbtool')
PART = 'vendor'
FS_BYTES = 1715347456
PART_BYTES = 1728868352
BLOCK = 4096
SOURCE_SHA = '24ce96ff339c698c44e6d94887e04edd9e79eb0605ccabce783fafb638f1c5a6'
PROP_SHA = '484775b06638bd7050c73aa3daf58e1ec0f114ab471dca95861f8db5488d9f01'
BRIDGE_SHA = '5418620a26fcbe0b278e79b71d033e9e2c2c94c418e526a91589fec2c98b9fef'
TRANSFER_SHA = 'f3bbfc76a2c49fb1375ca299492f922b1d47d6f57fbbcf35faf6732da3ed5f50'
PROP = '/default.prop'
BRIDGE = '/etc/selinux/plat_pub_versioned.cil'
OLD = b'\nro.zygote=zygote64_32\n'
NEW = b'\nro.zygote=zygote64   \n'


def debugfs(image, action):
    return RUN('debugfs', '-R', action, image).stdout


def copy_ext4_prefix(source, raw):
    if source.stat().st_size != PART_BYTES:
        raise ValueError('Source partition size differs from RC6')
    fingerprint = sha256()
    with source.open('rb') as stream, raw.open('xb') as out:
        remaining = FS_BYTES
        while remaining:
            chunk = stream.read(min(remaining, 4 << 20))
            if not chunk:
                raise ValueError('Truncated RC6 Vendor image')
            out.write(chunk)
            fingerprint.update(chunk)
            remaining -= len(chunk)
        tail = stream.read()
    fingerprint.update(tail)
    if fingerprint.hexdigest() != SOURCE_SHA:
        raise ValueError('Source digest differs from the RC6 Vendor partition')
    return tail


def replace_zygote(source, image):
    original = debugfs(source, f'cat {PROP}')
    stat = debugfs(source, f'stat {PROP}')
    blocks = debugfs(source, f'blocks {PROP}').split()
    if (sha256(original).hexdigest() != PROP_SHA or original.count(OLD) != 1
            or len(blocks) != 1 or not blocks[0].isdigit()
            or b'Links: 1 ' not in stat or b'u:object_r:vendor_file:s0' not in stat):
        raise ValueError('The exact RC6 Vendor property file or one-block footprint differs')
    block = int(blocks[0])
    if not 0 < block < FS_BYTES // BLOCK or not 0 < len(original) <= BLOCK:
        raise ValueError('The property block falls outside the validated ext4 payload')
    patched = original.replace(OLD, NEW)
    if len(patched) != len(original):
        raise ValueError('The zygote override must preserve the exact inode size')
    with image.open('r+b') as stream:
        stream.seek(BLOCK * block)
        if stream.read(len(original)) != original:
            raise ValueError('The mapped block differs from debugfs readback')
        stream.seek(BLOCK * block)
        stream.write(patched)
    if debugfs(image, f'cat {PROP}') != patched or debugfs(image, f'stat {PROP}') != stat:
        raise ValueError('New properties or preserved inode metadata failed direct readback')
    if sha256(debugfs(image, f'cat {BRIDGE}')).hexdigest() != BRIDGE_SHA:
        raise ValueError('The approved V5 Vendor policy bridge differs')
    changed, scratch = EXT['change_block_audit'](source, image, {block}, FS_BYTES)
    if changed != 1 or scratch:
        raise ValueError('The patched ext4 payload changed blocks outside the exact property block')
    return block, sha256(patched).hexdigest()


def transfer_data(archive):
    with ZipFile(archive) as package:
        manifest = json.loads(package.read('p3s-image-manifest.json'))
        transfer = package.read('vendor.transfer.list')
        patch = package.read('vendor.patch.dat')
    if (manifest['scope'] != 'owner-unlocked-legacy-c2-rc6'
            or manifest['partitions'][PART] != {'bytes': PART_BYTES, 'sha256': SOURCE_SHA}
            or transfer != EXT['BUILD']['transfer'](PART_BYTES).encode()
            or sha256(transfer).hexdigest() != TRANSFER_SHA or patch):
        raise ValueError('Expected the exact published RC6 Vendor transfer geometry')
    return transfer


def stage(source, archive, output):
    transfer = transfer_data(archive)
    if output.exists() or not output.parent.is_dir():
        raise ValueError('Use an unused output directory in the RC7 staging folder')
    with tempfile.TemporaryDirectory(prefix='rc7-vendor-zygote-', dir=output.parent) as temp:
        folder = Path(temp)
        candidate = folder / 'candidate'
        candidate.mkdir()
        raw = candidate / 'vendor.img'
        original_tail = copy_ext4_prefix(source, raw)
        before_geometry = GEOMETRY(raw)
        if before_geometry[0] * before_geometry[1] != FS_BYTES or before_geometry[1] != BLOCK:
            raise ValueError('Unexpected exact RC6 Vendor ext4 payload geometry')
        module, avb, salt = EXT['tail_descriptor'](AVB, raw, original_tail, PART)
        changed_block, edited_sha = replace_zygote(source, raw)
        check = RUN('e2fsck', '-fn', raw)
        if GEOMETRY(raw) != before_geometry:
            raise ValueError('Vendor geometry or UUID changed')
        _, size, integrity = EXT['AVB_BUILD']['make_hashtree_tail'](module, avb, raw, PART, salt)
        if size != FS_BYTES or len(integrity) != len(original_tail):
            raise ValueError('Regenerated Vendor hashtree has changed allocation geometry')
        tail = folder / 'vendor.avb-tail'
        tail.write_bytes(integrity)
        compressed = candidate / 'vendor.new.dat.br'
        sha, _ = EXT['compress_staged'](PART, raw, tail, compressed)
        with raw.open('ab') as out:
            out.write(integrity)
        if raw.stat().st_size != PART_BYTES or DIGEST(raw) != sha:
            raise ValueError('The complete Vendor image failed SHA-256 readback')
        checked_avb = RUN(AVB, 'verify_image', '--image', raw)
        (candidate / 'e2fsck.log').write_bytes(check.stdout + check.stderr)
        (candidate / 'avbtool.log').write_bytes(checked_avb.stdout + checked_avb.stderr)
        (candidate / 'vendor.transfer.list').write_bytes(transfer)
        (candidate / 'vendor.patch.dat').write_bytes(b'')
        receipt = {'partition': PART, 'source_rc6_partition_sha256': SOURCE_SHA,
                   'filesystem': 'ext4', 'filesystem_uuid': before_geometry[2],
                   'image_path': str(output / raw.name), 'image_bytes': PART_BYTES,
                   'image_sha256': sha, 'data_path': str(output / compressed.name),
                   'data_bytes': compressed.stat().st_size, 'data_sha256': DIGEST(compressed),
                   'filesystem_bytes': FS_BYTES, 'block_size': BLOCK,
                   'transfer_list_sha256': TRANSFER_SHA, 'changed_ext4_blocks': [changed_block],
                   'ext4_check_passed': True, 'exact_brotli_readback': True, 'local_hashtree_verified': True,
                   'v5_vendor_policy_bridge_sha256': BRIDGE_SHA,
                   'file_update': {'path': PROP, 'from': 'zygote64_32', 'to': 'zygote64',
                                   'before_sha256': PROP_SHA, 'after_sha256': edited_sha,
                                   'inode_metadata_and_label_preserved': True}}
        (candidate / 'partition-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        candidate.replace(output)
    print(f'Verified RC7 Vendor {sha} at {output}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('source', 'archive', 'output'):
        parser.add_argument(f'--{option}', type=Path, required=True)
    args = parser.parse_args()
    stage(args.source.resolve(), args.archive.resolve(), args.output.resolve())
