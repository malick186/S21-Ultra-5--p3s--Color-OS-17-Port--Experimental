# Boot investigation

The release tested on the handset was ColorOS 17.0.1.203 RC7. Recovery accepted the package and its readback passed. The subsequent handset boot entered Samsung Download Mode. The retained log ended at the kernel handoff, so the handset trigger remains unresolved.

## Enforcing VM comparison

| Test | Observed result |
| --- | --- |
| Exact ColorOS partitions with the working MonsterROM kernel | The guest activated five bootstrap APEX packages and registered `vold`. `lmkd` repeatedly aborted before zygote. |
| Capture at the first reported `lmkd` crash | The backtrace showed `libmemevents.so` at `0x5088` in the global constructor. The ELF relocation identifies that call as `abort`. The check at `0x439c` branches there when `__system_property_get("ro.build.version.sdk_full", ...)` returns zero or less. |
| MonsterROM `liblog.so` in ColorOS | The same `libmemevents.so` constructor frame recurred. |
| MonsterROM Runtime APEX in full ColorOS | Init reported four `lmkd` aborts before timeout. The guest could not reach `tombstoned` to obtain a new backtrace. |
| Six measured MonsterROM partitions in the same QEMU machine | MonsterROM compiled its own enforcing policy and started `lmkd`. Init reported no `lmkd` abort during the 235-second control. The guest timed out after entering services that depend on physical handset hardware. |
| ColorOS native SELinux setup | The initial guest lacked the first-stage tmpfs at `/second_stage_resources`. After that mount was added, Android init loaded policy and then aborted because `/system/xbin/overlay_remounter` was missing. Both the release System and the inspected donor System lack that path. This execution stopped before `lmkd` started. |
| ColorOS with only the SDK-full property label changed | The full 13-partition guest kept V5 SELinux enforcing, started `lmkd`, and reported no `lmkd` exit or abort before the 250-second host timeout. The original ColorOS daemon, its libraries and Runtime APEX were retained. |
| ColorOS native SELinux setup with the label fix | All 13 logical images were mounted. The guest omitted the six early Product overlay mounts so init did not require `overlay_remounter`. Init loaded SELinux policy, started `lmkd` and reported no `lmkd` exit or abort before the 235-second host timeout. |
| Direct Product overlay observation during native ColorOS startup | An observer read PID 1’s mount table and verified all six expected overlay targets as read-only, using the source name from the shipped init commands. Android init then started `lmkd` with SELinux enforcing. |

The `libmemevents.so` copies have the same executable bytes and differ in their 16-byte ELF build IDs. The same code runs on the handset in MonsterROM. The ColorOS guest failure therefore depends on its surrounding execution environment, beyond the library’s executable bytes. The native-policy failure is earlier than the previously reproduced constructor failure. Its role in the handset transition to Download Mode remains unverified.

Both System images declare `ro.build.version.sdk_full=37.0`. The measured platform property contexts label the SDK major version as `build_prop` but lack a corresponding exact entry for `sdk_full`. The enforcing ColorOS logs show `lmkd` being denied reads of `default_prop`. Labeling only `ro.build.version.sdk_full` with the existing `build_prop` type and `string` schema cleared the observed constructor abort in the controlled comparison. The property value, compiled SELinux rules and daemon binaries were identical across the label-only test.

Both fixed runs reached post-filesystem services. The working MonsterROM control and ColorOS both started Samsung’s `tz_service` and saw it exit with status 1 in this VM. ColorOS additionally logged an enforcing denial when `tzdaemon` tried to read `vendor_teegris_prop`. An offline access-vector query confirmed that both tested ColorOS policies deny `open` and `read` for that domain and property type. The shared VM failure leaves the role of the extra ColorOS denial in a physical boot unverified. No TrustZone permissions were changed.

The RC7 System image already includes six read-only Product overlay commands in its second-stage `early-init` action. The native VM run leaves those commands in place, while omitting the earlier mounts by the test harness that trigger upstream init’s `overlay_remounter` check. The log also shows an earlier donor overlay attempt looking for missing `/mnt/vendor/my_*` lower directories in the guest. [AOSP init source](https://android.googlesource.com/platform/system/core/+/android16-release/init/selinux.cpp)

The VM uses the measured kernel, generic ARM64 hardware, read-only ROM images and disposable guest RAM. Handset-specific secure storage, modem and trusted-execution hardware are outside its coverage. The latest handset check confirmed MonsterROM on C2, boot complete with SELinux enforcing and user storage unlocked.

## MonsterROM-based RC8 test

The SDK-full label is embedded in the actual staged System image. The EROFS check and standalone hashtree verify. All core bytes outside the property-context data extent match RC7. With the exact MonsterROM kernel, the guest loaded the ColorOS policy with SELinux enforcing, mounted all six read-only Product overlays and started `lmkd` without a reported exit before timeout. This run used the on-image label without the guest property-context override.

The staged Vendor BOOT retains the MonsterROM DTB and all other ramdisk entries. The two first-stage fstab copies use ext4 for the staged Vendor and ODM files, and map all eight donor mountpoints. Both fstab copies and the regenerated footer passed readback. The 13 logical images fit the measured `super` group when they replace the current contents. The test installer verifies the measured TWRP, boot-area images and primary and backup layout pages before writing. Its payload covers the logical images and Vendor BOOT. It does not write `userdata` or `metadata`. A handset boot and access to existing encrypted data still require verification.

## RC9 TrustZone policy repair

On the SM-G998B, RC8 reached native second-stage init with SELinux enforcing. `lmkd` ran through the captured boot. The Samsung `tz_service` exited with status 1 on 41 starts while `teegris_v4.rc` waited for `vendor.tzdaemon=Ready`. The enforcing log repeatedly denied `tzdaemon` a read of `vendor_teegris_prop`. The handset was restored to MonsterROM, and Android reported a completed enforcing boot with the original shared-storage test file intact.

RC8 and the measured MonsterROM image have byte-identical TrustZone executables and init configuration. The Samsung vendor input and MonsterROM’s shipped policy both allow `tzdaemon` and `tztsd` to open and read `vendor_teegris_prop`. An ODM subtraction removed those permissions from a set of 63 domains. RC9 removes only these two domains from that single subtraction. The strict compiler accepted the complete policy and the compiled comparison reports exactly four restored permissions with no removals or permissive domains. Both readiness properties retain their previous writer and init reader permissions.

The ODM image carries both the compiled policy and the corresponding CIL. The existing ext4 labels, selection stamps, AVB hashtree geometry and recovery transfer size were verified. The exact staged image reached `lmkd` and `tz_service` with enforcing policy in QEMU. The targeted property denial did not recur. The generic VM still saw `tz_service` exit, and the handset boot log shows the Samsung secure-world driver activity that this VM lacks. The TrustZone hardware handshake still requires a handset boot test. The RC9 installer retains the measured RC8 MonsterROM prerequisites and writes the same targets. Use `RC7_ODM_IMAGE` to select the staged ODM in the enforcing guest.

## Reproducing the VM comparison

The runner and capture code are in [`rc7-qemu`](../work/coloros17/rc7-qemu). The MonsterROM mode expects local read-only partition images via `RC7_MONSTER_IMAGES`. Use `RC7_LABEL_SDK_FULL=1` for the one-property fix. Use `RC7_NATIVE_POLICY_SETUP=1` with `RC7_OBSERVE_PRODUCT_OVERLAYS=1` and the donor image set to check the six second-stage mounts. The observer requires read-only overlay entries for `/product/app`, `/product/priv-app`, `/product/lib64`, `/product/lib`, `/product/etc/permissions`, and `/product/framework`. The host checks that Android init reports success for the observer’s exact process ID. Increase `RC7_QEMU_TIMEOUT` if the host times out before the observer reports. The capture option `RC7_CAPTURE_ABORT=1` pauses at the first reported `lmkd` abort, recovers diagnostic records and removes the temporary guest RAM snapshot.
