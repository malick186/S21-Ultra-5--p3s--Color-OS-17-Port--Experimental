"""Synthetic host tests for the stock-first pstore retention receipts."""

from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('verify-log-retention.py')
SPEC = importlib.util.spec_from_file_location('verify_log_retention', SCRIPT)
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)
MARKER = 'P3S_LOG_RETENTION_V1_0123456789abcdef0123456789abcdef'
PAYLOAD = b'\x00\xffolder log record\x00' + (MARKER + '\n').encode('ascii')
RECORD = 'pmsg-ramoops-0'


class RetentionTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.capture = self.directory / 'capture'
        self.capture.mkdir()
        self.arm = {'schema': 1, 'marker': MARKER, 'origin': 'stock-c2-pmsg',
                    'producer_boot_id': '5b0bb299-a9e2-4465-bb98-38101c6326bf',
                    'selinux_enforcing': True, 'armed_utc': '2026-11-30T16:04:01.0476381Z'}
        self.download = {'schema': 1, 'marker': MARKER, 'mode': 'download', 'model': 'SM-G998B',
                         'bootloader': 'G998BXXSJHZC2', 'observed_utc': '2026-11-30T16:04:07+00:00'}
        self.receipt = {'schema': 1, 'marker': MARKER, 'recovery': 'owner-orangefox',
                        'recovery_boot_id': 'e3af9a11-c350-4d05-9877-9a8470c17b0d',
                        'captured_utc': '2026-11-30T16:04:49Z', 'records': {}}

    def run_verifier(self):
        for path, receipt in ((self.directory / 'arm.json', self.arm),
                              (self.directory / 'download.json', self.download),
                              (self.capture / 'receipt.json', self.receipt)):
            path.write_text(json.dumps(receipt), encoding='utf-8-sig')
        return VERIFIER.verify_retention(self.directory)

    def put_record(self, name, data):
        (self.capture / name).write_bytes(data)
        self.receipt['records'][name] = {'bytes': len(data), 'sha256': sha256(data).hexdigest()}

    def test_raw_marker_and_unknown_route(self):
        self.put_record(RECORD, PAYLOAD)
        result = self.run_verifier()
        self.assertEqual(result['status'], 'retained')
        self.assertEqual(result['matches'], {RECORD: 1})
        self.assertEqual(result['recovery_setup'], 'unknown')
        self.assertIsNone(result['recovery_selinux_enforcing'])

    def test_extra_recovery_flash_stays_visible(self):
        self.download['recovery_setup'] = 'flashed-in-download'
        self.put_record(RECORD, PAYLOAD)
        result = self.run_verifier()
        self.assertEqual(result['status'], 'retained')
        self.assertIn('extra recovery flash', result['caveats'][0])

    def test_stale_boot_or_trial_is_invalid(self):
        with self.subTest('same boot'):
            self.receipt['recovery_boot_id'] = self.arm['producer_boot_id']
            with self.assertRaisesRegex(ValueError, 'new kernel boot ID'):
                self.run_verifier()
        with self.subTest('different marker'):
            self.download['marker'] = MARKER[:-1] + '0'
            with self.assertRaisesRegex(ValueError, 'different retention trials'):
                self.run_verifier()

    def test_requires_download_mode_exact_build_and_enforcing_producer(self):
        for field, bad in (('mode', 'fastboot'), ('bootloader', 'G998BXXSIHYJ1'), ('model', 'SM-G998U')):
            old = self.download[field]
            self.download[field] = bad
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'expected SM-G998B'):
                self.run_verifier()
            self.download[field] = old
        self.arm['selinux_enforcing'] = False
        with self.assertRaisesRegex(ValueError, 'enforcing environment'):
            self.run_verifier()

    def test_console_other_logs_and_unterminated_marker_are_not_evidence(self):
        (self.capture / 'recovery.log').write_bytes(PAYLOAD)
        self.put_record('console-ramoops-0', PAYLOAD)
        self.put_record(RECORD, PAYLOAD[:-1])
        self.assertEqual(self.run_verifier()['status'], 'not_observed')

    def test_duplicate_marker_is_ambiguous(self):
        self.put_record(RECORD, PAYLOAD)
        self.put_record('pmsg-ramoops-1', PAYLOAD)
        self.assertEqual(self.run_verifier()['status'], 'ambiguous')

    def test_transport_identity_and_recovery_enforcement(self):
        self.put_record(RECORD, PAYLOAD)
        self.arm['producer_transport_sha256'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'transport hashes must be present and identical'):
            self.run_verifier()
        self.receipt['recovery_transport_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'transport hashes must be present and identical'):
            self.run_verifier()
        self.receipt['recovery_transport_sha256'] = 'a' * 64
        self.receipt['selinux_enforcing'] = True
        result = self.run_verifier()
        self.assertEqual(result['status'], 'retained')
        self.assertEqual(result['transport_identity_sha256'], 'a' * 64)
        self.assertIs(result['recovery_selinux_enforcing'], True)
        self.receipt['selinux_enforcing'] = 'true'
        with self.assertRaisesRegex(ValueError, 'must be a boolean'):
            self.run_verifier()

    def test_hash_inventory_traversal_and_size_are_checked(self):
        self.put_record(RECORD, PAYLOAD)
        self.receipt['records'][RECORD]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'differ from the receipt'):
            self.run_verifier()
        self.receipt['records'] = {'../pmsg-ramoops-0': {'bytes': 0, 'sha256': '0' * 64}}
        with self.assertRaisesRegex(ValueError, 'raw ramoops record basenames'):
            self.run_verifier()
        self.receipt['records'] = {}
        with self.assertRaisesRegex(ValueError, 'do not match the capture receipt'):
            self.run_verifier()
        self.receipt['records'][RECORD] = {'bytes': VERIFIER.MAX_RECORD_BYTES + 1, 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'Invalid size'):
            self.run_verifier()

    def test_candidate_requires_enforcing_mounted_pstore_and_exact_hashes(self):
        self.put_record(RECORD, PAYLOAD)
        self.arm.update(recovery_profile=VERIFIER.ENFORCING_PROFILE,
                        producer_transport_sha256='a' * 64)
        self.receipt.update(recovery_profile=VERIFIER.ENFORCING_PROFILE,
                            recovery_transport_sha256='a' * 64,
                            recovery_sha256=VERIFIER.ENFORCING_RECOVERY,
                            vbmeta_sha256=VERIFIER.OWNER_VBMETA,
                            selinux_enforcing=True, pstore_mounted=True)
        self.assertEqual(self.run_verifier()['status'], 'retained')
        for field, invalid in (('pstore_mounted', False), ('selinux_enforcing', False),
                               ('recovery_sha256', 'b' * 64), ('recovery_profile', None)):
            with self.subTest(field=field):
                value, self.receipt[field] = self.receipt[field], invalid
                with self.assertRaisesRegex(ValueError, 'pinned enforcing C2 recovery'):
                    self.run_verifier()
                self.receipt[field] = value

    def test_utc_order_preserves_power_shell_seven_digit_precision(self):
        self.download['observed_utc'] = '2026-11-30T16:04:01.0476382+00:00'
        self.receipt['captured_utc'] = '2026-11-30T16:04:01.0476383Z'
        self.assertEqual(self.run_verifier()['status'], 'not_observed')
        self.receipt['captured_utc'] = '2026-11-30T16:04:01.0476380Z'
        with self.assertRaisesRegex(ValueError, 'out of order'):
            self.run_verifier()

    def test_cli_exit_status_for_empty_capture_and_pass(self):
        self.assertEqual(self.run_verifier()['status'], 'not_observed')
        command = [sys.executable, '-B', str(SCRIPT), str(self.directory)]
        missed = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertEqual(missed.returncode, 2)
        self.assertEqual(json.loads(missed.stdout)['status'], 'not_observed')
        self.put_record(RECORD, PAYLOAD)
        self.run_verifier()
        output = self.directory / 'verification.json'
        retained = subprocess.run([*command, '--output', str(output)], text=True, capture_output=True, check=False)
        self.assertEqual(retained.returncode, 0, retained.stderr)
        self.assertEqual(json.loads(output.read_text())['status'], 'retained')
        repeated = subprocess.run([*command, '--output', str(output)], text=True, capture_output=True, check=False)
        self.assertEqual(repeated.returncode, 1)


if __name__ == '__main__':
    unittest.main()
