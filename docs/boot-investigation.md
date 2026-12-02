# Boot investigation

The release tested on the handset was ColorOS 17.0.1.203 RC7. Recovery accepted the package and its readback passed. The subsequent handset boot entered Samsung Download Mode. The retained log ended at the kernel handoff, so the handset trigger remains unresolved.

## Enforcing VM comparison

| Test | Observed result |
| --- | --- |
| Exact ColorOS partitions with the working MonsterROM kernel | The guest activated five bootstrap APEX packages and registered `vold`. `lmkd` repeatedly aborted before zygote. |
| Capture at the first reported `lmkd` crash | The backtrace showed `libmemevents.so` at `0x5088` in the global constructor. Static inspection places that frame on the C++ vector length-error path. The value that triggered the branch remains unknown. |
| MonsterROM `liblog.so` in ColorOS | The same `libmemevents.so` constructor frame recurred. |
| MonsterROM Runtime APEX in full ColorOS | Init reported four `lmkd` aborts before timeout. The guest could not reach `tombstoned` to obtain a new backtrace. |
| Six measured MonsterROM partitions in the same QEMU machine | MonsterROM compiled its own enforcing policy and started `lmkd`. Init reported no `lmkd` abort during the 235-second control. The guest timed out after entering services that depend on physical handset hardware. |
| ColorOS native SELinux setup | The initial guest lacked the first-stage tmpfs at `/second_stage_resources`. After that mount was added, Android init loaded policy and then aborted because `/system/xbin/overlay_remounter` was missing. Both the release System and the inspected donor System lack that path. This execution stopped before `lmkd` started. |

The `libmemevents.so` copies have the same executable bytes and differ in their 16-byte ELF build IDs. The same code runs on the handset in MonsterROM. The ColorOS guest failure therefore depends on its surrounding execution environment, beyond the library’s executable bytes. The native-policy failure is earlier than the previously reproduced constructor failure. Its role in the handset transition to Download Mode remains unverified.

The VM uses the measured kernel, generic ARM64 hardware, read-only ROM images and disposable guest RAM. Handset-specific secure storage, modem and trusted-execution hardware are outside its coverage. The latest handset check confirmed MonsterROM on C2, boot complete with SELinux enforcing and user storage unlocked.

The runner and capture code are in [`rc7-qemu`](../work/coloros17/rc7-qemu). The MonsterROM mode expects local read-only partition images via `RC7_MONSTER_IMAGES`. ColorOS native policy setup and crash capture are enabled with `RC7_NATIVE_POLICY_SETUP=1` and `RC7_CAPTURE_ABORT=1`. The capture tool pauses at the first reported `lmkd` abort, recovers diagnostic records and removes the temporary guest RAM snapshot.
