#!/usr/bin/env python3
"""Verify receipts from one SM-G998B stock-first pstore retention trial."""

import argparse
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from uuid import UUID


MARKER = re.compile(r'P3S_LOG_RETENTION_V1_[0-9a-f]{32}')
RECORD = re.compile(r'(?:console|dmesg|pmsg|ftrace)-ramoops-[0-9]+(?:\.enc\.z)?')
DIGEST = re.compile(r'[0-9a-f]{64}')
UTC_TIME = re.compile(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(?:Z|\+00:00)')
MAX_RECEIPT_BYTES = 128 * 1024
MAX_RECORD_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 32
RESULT_CODES = {'retained': 0, 'not_observed': 2, 'ambiguous': 2}
ENFORCING_PROFILE = 'c2-orangefox-enforcing-startup'
ENFORCING_RECOVERY = '9bb52df257d3964acdca7ae535442d6142a757151a0a1c4843507c06767804dd'
RECOVERY_PROFILES = {
    'c2-enforcing-orangefox': 'f0f575d1a17b4b1d656a816076db996e4412d6d707360b49f994eef69640ffeb',
    'c2-kernel-enforcing-orangefox': 'cc339ac757e1d5962a9d2d892a949ec14837f73dffa6c90c80c994d23225d0cb',
    ENFORCING_PROFILE: ENFORCING_RECOVERY,
}
OWNER_VBMETA = 'fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221'


def read_bounded(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Expected an ordinary file at {path}')
    with path.open('rb') as source:
        result = source.read(limit + 1)
    if len(result) > limit:
        raise ValueError(f'{path.name} exceeds the diagnostic size limit')
    return result


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate JSON fields')
    return result


def read_receipt(path):
    result = json.loads(read_bounded(path, MAX_RECEIPT_BYTES).decode('utf-8-sig'),
                        object_pairs_hook=unique_fields)
    if not isinstance(result, dict) or type(result.get('schema')) is not int or result['schema'] != 1:
        raise ValueError(f'Invalid schema in {path.name}')
    return result


def parse_time(receipt, field):
    value = receipt.get(field)
    match = UTC_TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError(f'{field} must be an ISO 8601 UTC timestamp')
    return datetime.fromisoformat(match[1]), int((match[2] or '').ljust(7, '0'))


def parse_boot_id(receipt, field):
    value = receipt.get(field)
    if not isinstance(value, str):
        raise ValueError(f'{field} must be a canonical kernel boot UUID')
    identifier = UUID(value)
    if str(identifier) != value or not identifier.int:
        raise ValueError(f'{field} must be a canonical kernel boot UUID')
    return value


def scan_records(directory, records, marker):
    if not isinstance(records, dict) or len(records) > MAX_RECORDS:
        raise ValueError('Invalid pstore record inventory')
    if any(not RECORD.fullmatch(name) for name in records):
        raise ValueError('The receipt must list only raw ramoops record basenames')
    present = {path.name for path in directory.iterdir() if RECORD.fullmatch(path.name)}
    if present != set(records):
        raise ValueError('The raw ramoops files do not match the capture receipt')

    matches = {}
    total_bytes = 0
    pattern = (marker + '\n').encode('ascii')
    for name, details in sorted(records.items()):
        if not isinstance(details, dict):
            raise ValueError(f'Invalid receipt entry for {name}')
        count, digest = details.get('bytes'), details.get('sha256')
        if (type(count) is not int or not 0 <= count <= MAX_RECORD_BYTES
                or not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
            raise ValueError(f'Invalid size or SHA-256 for {name}')
        total_bytes += count
        if total_bytes > MAX_TOTAL_BYTES:
            raise ValueError('The captured ramoops records exceed the total size limit')
        data = read_bounded(directory / name, count)
        if len(data) != count or sha256(data).hexdigest() != digest:
            raise ValueError(f'Captured bytes differ from the receipt for {name}')
        if name.startswith('pmsg-ramoops-'):
            occurrences = data.count(pattern)
            if occurrences:
                matches[name] = occurrences
    return matches, total_bytes


def verify_retention(run_directory):
    capture_directory = run_directory / 'capture'
    if capture_directory.is_symlink() or not capture_directory.is_dir():
        raise ValueError('Expected a capture directory in the selected run')
    arm = read_receipt(run_directory / 'arm.json')
    download = read_receipt(run_directory / 'download.json')
    capture = read_receipt(capture_directory / 'receipt.json')

    marker = arm.get('marker')
    if not isinstance(marker, str) or not MARKER.fullmatch(marker):
        raise ValueError('Invalid retention marker')
    if download.get('marker') != marker or capture.get('marker') != marker:
        raise ValueError('The receipts identify different retention trials')
    origin = arm.get('origin')
    if origin not in ('stock-c2-pmsg', 'owner-orangefox-pmsg') or arm.get('selinux_enforcing') is not True:
        raise ValueError('The producer receipt must identify a supported enforcing environment')
    if (download.get('mode'), download.get('model'), download.get('bootloader')) != (
            'download', 'SM-G998B', 'G998BXXSJHZC2'):
        raise ValueError('The download receipt does not identify the expected SM-G998B C2 Download Mode')
    if capture.get('recovery') != 'owner-orangefox':
        raise ValueError('The capture receipt does not identify owner OrangeFox')
    transport = arm.get('producer_transport_sha256')
    if 'producer_transport_sha256' in arm or 'recovery_transport_sha256' in capture:
        if (not isinstance(transport, str) or not DIGEST.fullmatch(transport)
                or capture.get('recovery_transport_sha256') != transport):
            raise ValueError('The producer and recovery transport hashes must be present and identical')
    recovery_enforcing = capture.get('selinux_enforcing')
    if 'selinux_enforcing' in capture and type(recovery_enforcing) is not bool:
        raise ValueError('Recovery SELinux enforcement must be a boolean when recorded')
    if 'recovery_profile' in arm or 'recovery_profile' in capture:
        profile = arm.get('recovery_profile')
        if (not isinstance(profile, str) or profile not in RECOVERY_PROFILES
                or capture.get('recovery_profile') != profile
                or capture.get('recovery_sha256') != RECOVERY_PROFILES[profile]
                or capture.get('vbmeta_sha256') != OWNER_VBMETA
                or recovery_enforcing is not True or capture.get('pstore_mounted') is not True
                or not transport):
            raise ValueError('Incomplete proof from the pinned enforcing C2 recovery')
    producer_id = parse_boot_id(arm, 'producer_boot_id')
    recovery_id = parse_boot_id(capture, 'recovery_boot_id')
    if producer_id == recovery_id:
        raise ValueError('Recovery must have a new kernel boot ID')
    if not parse_time(arm, 'armed_utc') < parse_time(download, 'observed_utc') < parse_time(capture, 'captured_utc'):
        raise ValueError('The arm, Download Mode, and recovery timestamps are out of order')

    route = download.get('recovery_setup', 'unknown')
    if 'recovery_setup' in download and route not in ('already-installed', 'flashed-in-download'):
        raise ValueError('Invalid recovery_setup value in the download receipt')
    setup_notes = {
        'already-installed': 'The receipt identifies recovery as already installed at Download Mode entry.',
        'flashed-in-download': 'The result covers the extra recovery flash performed in Download Mode.',
        'unknown': 'The receipt left the recovery installation history unrecorded.',
    }
    records = capture.get('records')
    matches, captured_bytes = scan_records(capture_directory, records, marker)
    occurrences = sum(matches.values())
    status = 'retained' if occurrences == 1 else ('ambiguous' if occurrences else 'not_observed')
    return {
        'schema': 1,
        'status': status,
        'marker': marker,
        'origin': origin,
        'model': download['model'],
        'bootloader': download['bootloader'],
        'producer_boot_id': producer_id,
        'recovery_boot_id': recovery_id,
        'transport_identity_sha256': transport,
        'recovery_selinux_enforcing': recovery_enforcing,
        'recovery_profile': capture.get('recovery_profile'),
        'armed_utc': arm['armed_utc'],
        'download_observed_utc': download['observed_utc'],
        'captured_utc': capture['captured_utc'],
        'recovery_setup': route,
        'record_count': len(records),
        'record_bytes': captured_bytes,
        'matches': matches,
        'caveats': [setup_notes[route], 'The result covers the recorded software reboot route and recovery. '
                    'Hardware fault resets require their own capture.'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run_directory', type=Path)
    parser.add_argument('--output', type=Path, help='Write the report to a new file instead of stdout')
    args = parser.parse_args()
    try:
        result = verify_retention(args.run_directory)
        report = json.dumps(result, indent=2) + '\n'
        if args.output:
            with args.output.open('x', encoding='utf-8', newline='\n') as target:
                target.write(report)
        else:
            sys.stdout.write(report)
    except (OSError, ValueError) as error:
        print(f'Unable to verify retention receipts. {error}', file=sys.stderr)
        return 1
    return RESULT_CODES[result['status']]


if __name__ == '__main__':
    sys.exit(main())
