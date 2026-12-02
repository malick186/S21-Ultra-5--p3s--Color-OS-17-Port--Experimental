#!/usr/bin/env python3
"""Record what measured Android init reached with the two enforcing policies."""
import hashlib
import json
from pathlib import Path
import sys


directory = Path(__file__).resolve().parent
input_logs = {
    'unmodified_v4': directory / 'exact-init-v4.log',
    'unmodified_v5': directory / 'exact-init-v5.log',
    'corrected_v4': directory / 'corrected-parser-v4.log',
    'corrected_v5': directory / 'corrected-parser-v5.log',
}
raw = {key: path.read_bytes() for key, path in input_logs.items()}
logs = {key: data.decode(errors='replace') for key, data in raw.items()}
kernel = '72fa259ddd28fd765149030658fcf644b0bccf622a081c1204496945ae9d190b'
android_init = '3c420063f9c1903352b0980cb44689a5'
patched_init = 'bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee'
property_abort = 'init: Failed to initialize property area'
expected = {
    'unmodified_v4': (property_abort, android_init, "Restarting system with command 'reboot_target=recovery'"),
    'unmodified_v5': ("property file '/vendor/default.prop'", 'InitFatalReboot: signal 6',
                      '"/bootstrap-apex"'),
    'corrected_v4': ('RC7_FIXTURE_EXEC /system/bin/init second_stage enforcing=1', patched_init,
                     property_abort, android_init, "Restarting system with command 'recovery'"),
    'corrected_v5': ('RC7_FIXTURE_EXEC /system/bin/init second_stage enforcing=1', patched_init,
                     'init: Running restorecon...', "Restarting system with command 'recovery'"),
}
for key, checks in expected.items():
    if not all(value in logs[key] for value in (kernel, 'init second stage started!', 'QEMU_EXIT=0', *checks)):
        raise ValueError(f'{input_logs[key].name} does not prove its expected measurements')
if any(property_abort in logs[version] for version in ('unmodified_v5', 'corrected_v5')):
    raise ValueError('The V5 control still aborted during property-area creation')

result = {
    'scope': 'Measured release kernel and actual Android PID 1 on generic ARM64 hardware with premounted fixtures',
    'kernel_sha256': kernel,
    'donor_init_build_id': android_init,
    'corrected_init_sha256': patched_init,
    'selinux_enforcing_reported_by_corrected_guest': True,
    'v4_property_init_aborted': True,
    'v5_property_init_passed': True,
    'v5_parsed_vendor_default_prop': True,
    'corrected_v5_reached_second_stage_restorecon': True,
    'unmodified_fatal_restart_command': 'reboot_target=recovery',
    'corrected_fatal_restart_command': 'recovery',
    'handset_recovery_and_startup_verified': False,
    'log_sha256': {key: hashlib.sha256(data).hexdigest() for key, data in raw.items()},
}
Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
