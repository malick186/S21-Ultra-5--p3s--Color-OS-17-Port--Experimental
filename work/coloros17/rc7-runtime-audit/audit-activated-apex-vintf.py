#!/usr/bin/env python3
"""Run the official checker with VINTF XML from RC6 factory APEX payloads."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
from xml.etree import ElementTree as ET
from zipfile import ZipFile


AUDIT = Path(__file__).resolve().parent
APEX = runpy.run_path(str(AUDIT / 'audit-factory-apex.py'))
ROOT = APEX['ROOT']
DUMP = APEX['DUMP']
EXTRACT = DUMP.with_name('extract.erofs')
KERNEL = ROOT / 'kernel-fix/rc4-no-ksu/rebuilt-kernel.config'
CHECK = ROOT / 'validation/vintf-aosp-tools/bin/checkvintf'


def write_tree(image, path, filesystem, target):
    with tempfile.TemporaryDirectory(prefix='extract-vintf-') as temp:
        scratch = Path(temp)
        if filesystem == 'erofs':
            info = subprocess.run([DUMP, f'--path={path}', image], capture_output=True, text=True, check=True)
            if not info.stdout.startswith(f'Path : {path}\n'):
                if 'read inode failed' in info.stderr:
                    return {}
                raise ValueError(f'Could not inspect {image}:{path}')
            subprocess.run([EXTRACT, '-s', '-i', image, '-X', path, '-o', scratch],
                           capture_output=True, check=True)
            trees = [root for root in scratch.iterdir() if root.name != 'config']
            if len(trees) != 1:
                raise ValueError(f'Unexpected EROFS extraction root for {image}')
            source = trees[0] / path.lstrip('/')
        else:
            info = subprocess.run(['debugfs', '-R', f'stat {path}', image], capture_output=True, text=True, check=True)
            if 'File not found by ext2_lookup' in info.stderr:
                return {}
            if not info.stdout.startswith('Inode:'):
                raise ValueError(f'Could not inspect ext4 {image}:{path}')
            subprocess.run(['debugfs', '-R', f'rdump {path} {scratch}', image],
                           capture_output=True, check=True)
            source = scratch / 'vintf'
        if not source.is_dir():
            raise ValueError(f'Missing extracted VINTF directory from {image}:{path}')
        files = {}
        for item in source.rglob('*.xml'):
            if item.is_symlink() or not item.is_file():
                raise ValueError(f'Unexpected metadata object {item}')
            fragment = item.read_bytes()
            ET.fromstring(fragment)
            rel = item.relative_to(source)
            destination = target / rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(item, destination)
            files[rel.as_posix()] = sha256(fragment).hexdigest()
        return files


def apex_fragments(record, payload_path, destination):
    name = record['name']
    if not re.fullmatch(r'[a-zA-Z0-9_.-]+', name):
        raise ValueError(f'Invalid module name {name}')
    image, _, image_fs = APEX['IMAGES'][record['partition']]
    outer = APEX['contents'](image, record['path'], image_fs)
    if sha256(outer).hexdigest() != record['file_sha256']:
        raise ValueError(f'{name} differs from the audited factory input')
    with ZipFile(BytesIO(outer)) as archive:
        if record['capex']:
            with ZipFile(BytesIO(archive.read('original_apex'))) as original:
                payload = original.read('apex_payload.img')
        else:
            payload = archive.read('apex_payload.img')
    if payload[1024:1028] == bytes.fromhex('e2e1f5e0'):
        filesystem = 'erofs'
    elif payload[1080:1082] == bytes.fromhex('53ef'):
        filesystem = 'ext4'
    else:
        raise ValueError(f'Unrecognized filesystem in {name}')
    payload_path.write_bytes(payload)
    return write_tree(payload_path, '/etc/vintf', filesystem, destination)


def metadata():
    inventory = json.loads((AUDIT / 'factory-apex-verified.json').read_bytes())
    modules = inventory['modules']
    if inventory['duplicate_module_names']:
        raise ValueError('Factory APEX compatibility fixture requires unique module names')
    with tempfile.TemporaryDirectory(prefix='rc7-vintf-') as temp:
        root = Path(temp)
        partitions = tuple(APEX['IMAGES'])
        partition_receipts = {}
        for part, (image, _, filesystem) in APEX['IMAGES'].items():
            (root / part).mkdir()
            path = '/system/etc/vintf' if part == 'system' else '/etc/vintf'
            partition_receipts[part] = write_tree(image, path, filesystem, root / part / 'etc/vintf')
        apex = root / 'apex'
        apex.mkdir()
        payload = root / 'apex-payload.img'
        fragments = {}
        apex_info = ET.Element('apex-info-list')
        for record in modules:
            name = record['name']
            part = record['partition']
            path = record['path'] if part == 'system' else '/' + part + record['path']
            ET.SubElement(apex_info, 'apex-info', {
                'moduleName': name, 'partition': part.upper(),
                'modulePath': path, 'preinstalledModulePath': path,
                'versionCode': str(record['version']), 'versionName': '',
                'isFactory': 'true', 'isActive': 'true',
                'provideSharedApexLibs': str(record['shared_libs']).lower(),
            })
            files = apex_fragments(record, payload, apex / name / 'etc/vintf')
            if files:
                fragments[name] = files
        ET.ElementTree(apex_info).write(apex / 'apex-info-list.xml', encoding='utf-8', xml_declaration=True)
        command = [str(CHECK), '--check-compat', '--property', 'ro.product.first_api_level=30',
                   '--property', 'apex.all.ready=true', '--kernel', f'5.4.304:{KERNEL}']
        for part in (*partitions, 'apex'):
            command.extend(('--dirmap', f'/{part}:{root / part}'))
        check = subprocess.run(command, capture_output=True, text=True)
        log = (check.stdout + check.stderr).replace(str(root), '<fixture>')
        (AUDIT / 'activated-factory-apex-vintf.log').write_text(log)
    return {'scope': 'Hypothetical factory APEX activation fixture, with exact RC6 partition and module metadata',
            'partition_vintf_xml': partition_receipts, 'active_factory_apex_count': len(modules),
            'apex_vintf_xml': fragments, 'checkvintf_exit': check.returncode,
            'loaded_synthesized_active_list': 'Loaded APEX Infos from ' in log,
            'result': check.stdout.strip()}


if __name__ == '__main__':
    print(json.dumps(metadata(), indent=2))
