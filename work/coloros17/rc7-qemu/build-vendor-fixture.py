#!/usr/bin/env python3
"""Copy the exact early userspace Vendor files into a small read-only guest image."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile


image, output, receipt = map(Path, sys.argv[1:])


def ext4(command):
    return subprocess.run(['/usr/sbin/debugfs', '-R', command, str(image)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


paths = ['/build.prop', '/default.prop', '/ueventd.rc', '/etc/build.prop', '/etc/apexkeys.txt',
         '/bin/boringssl_self_test32', '/bin/boringssl_self_test64']
for directory in ('/etc/selinux', '/etc/init', '/apex'):
    for record in ext4(f'ls -p {directory}').decode().splitlines():
        split = record.split('/')
        if len(split) > 5 and split[2].startswith('100') and re.fullmatch(r'[A-Za-z0-9_.-]+', split[5]):
            paths.append(f'{directory}/{split[5]}')


def inode_metadata(path):
    metadata = ext4(f'stat {path}').decode()
    mode = re.search(r'Mode:\s+(0[0-7]{3})', metadata)
    owner = re.search(r'User:\s+(\d+)\s+Group:\s+(\d+)', metadata)
    if mode is None and owner is None:
        return None
    context = ext4(f'ea_get {path} security.selinux').decode()
    label = re.search(r'security\.selinux \(\d+\) = "(u:object_r:[A-Za-z0-9_]+:s0)(?:\\000)?"', context)
    if mode is None or owner is None or label is None:
        raise ValueError(f'Incomplete ext4 metadata for {path}')
    return int(mode[1], 8), int(owner[1]), int(owner[2]), label[1]


evidence = {}
directories = ('/', '/etc', '/etc/selinux', '/etc/init', '/apex', '/bin')
with tarfile.open(output, 'w', format=tarfile.PAX_FORMAT) as archive:
    for path in (*directories, *sorted(set(paths))):
        metadata = inode_metadata(path)
        if metadata is None:
            if path not in ('/etc/build.prop', '/etc/apexkeys.txt'):
                raise ValueError(f'Missing expected Vendor fixture source {path}')
            continue
        entry = tarfile.TarInfo(path.lstrip('/') or '.')
        entry.mode, entry.uid, entry.gid, label = metadata
        entry.pax_headers = {'SCHILY.xattr.security.selinux': label + '\0'}
        if path in directories:
            entry.type = tarfile.DIRTYPE
            archive.addfile(entry)
            continue
        data = ext4(f'cat {path}')
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
        evidence[path] = {'sha256': hashlib.sha256(data).hexdigest(), 'context': label, 'bytes': len(data)}
if not all(path in evidence for path in ('/etc/selinux/vendor_property_contexts', '/etc/selinux/vendor_file_contexts')):
    raise ValueError('The guest fixture must include both exact Vendor property and file contexts')
receipt.write_text(json.dumps(evidence, indent=2) + '\n')
