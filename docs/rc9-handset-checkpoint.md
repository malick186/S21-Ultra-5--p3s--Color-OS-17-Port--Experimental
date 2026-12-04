# RC9 setup-wizard checkpoint

This checkpoint documents the earlier setup-wizard trial. See the [verified RC9 fixes](rc9-verified-fixes.md) for later handset results.

The target is the Exynos Galaxy S21 Ultra SM-G998B (`p3s`) on Samsung C2 bootloader `G998BXXSJHZC2`. The port uses ColorOS `CPH2747_17.0.1.203(EX01)` and the working MonsterROM hardware baseline. On the latest trial, the signed System patch cleared the unresponsive Welcome screen. Setup advanced to Wi-Fi, where it remained blocked after Airplane mode was turned off. The latest run reached the setup wizard. Home and a live `getenforce` read remain unverified because Android ADB has yet to authorize the PC.

## Changes after the initial RC9 package

| Area | Change and observed result |
| --- | --- |
| TrustZone and early diagnostics | Restored narrow Samsung property reads, added cache-backed boot logging, and restored the original Samsung TrustZone node ownership. The handset proceeded into later Android services. |
| ART and APEX | Adjusted the Dalvik directory declaration for the retained Samsung storage implementation, corrected split-policy APEX lookup, and restored service contexts needed during startup. Clean boot reached Zygote and package optimization. |
| Shared memory and graphics | Selected memfd and added narrowly scoped policy for the measured SurfaceFlinger signal check. Restored Samsung Mali and ION node handling and removed the indefinite Qualcomm GPU wait from the first RenderEngine path. ColorOS displayed its boot animation. |
| Audio and USB debugging | Supplied the missing Samsung-compatible ARM32 C++ runtime and `libbase.so`, retained secure ADB authorization with debugging enabled, and assigned the audio shared-memory queue its own SELinux type. Android registered the Samsung audio HAL, AudioFlinger, and AudioPolicy with SELinux enforcing. Playback still needs a UI test. |
| Clean Data initialization | The preserved MonsterROM lock-settings database version blocked the ColorOS framework. After the separately authorized format, ColorOS mounted and encrypted fresh Data. The subsequent patch installers leave Data and metadata outside their write sets. |
| Persistent data service | Restored Samsung's original `0660 system:system` device-node rule for the existing persistent partition. Its Android checksum was valid. The phase 500 timeout cleared and Setup Wizard launched. |
| Qualcomm performance callback | Changed the one feedback query in `QPerformance.jar` to return unavailable on this Exynos image. The setup screen appeared after this repair. |
| Welcome freeze | The watchdog showed WindowManager waiting on SurfaceFlinger while holding its global lock. A compositor stack captured the second UniSkia RenderEngine path retrying a Qualcomm GPU node. The System update sends that path directly to its existing EGL initialization. Touch and buttons worked on the next trial. |
| Wi-Fi setup | Samsung's firmware, supplicant, and service declarations are present. The compiled policy permits standard Wi-Fi service lookups. A focused, bounded Wi-Fi log has been built and owner-signed. A fresh scan trace and the Wi-Fi repair remain pending. |

## Current image identities

| Image | SHA-256 |
| --- | --- |
| System with the input fix | `8b5177e62cd1ba3f9df7750fec81559d69f6d45e6e193e40e00bf18d7eb6c773` |
| Vendor with the compositor diagnostic used in the input test | `f7984e1a98210b417af9c9f6215ca32b89d4074ca0aaf53bbc17ea639c72c8c9` |
| ODM with the audio queue policy | `2bb4ae870a51d907040672bbdadb26609d659f885e28d5f437151b01fcf50017` |
| Pending Wi-Fi diagnostic Vendor | `329dd8c7ab9ee6ee3e331c5301ea370da185952211e6ef8be8131b789d1f4b56` |

The paired Wi-Fi diagnostic and rollback write Vendor only and check the exact recovery, Vendor BOOT, System, ODM, and Vendor baseline before applying any data. After switching ROMs, re-establish the measured RC9 baseline before using the diagnostic delta. The checkpoint is experimental and the Wi-Fi diagnostic needs a handset test before any Wi-Fi fix can be claimed.

The source includes the [Vendor diagnostics](../work/coloros17/boot-log-diagnostic/stage-rc9-tee-trace.py), [signed delta packager](../work/coloros17/boot-log-diagnostic/package-rc9-tee-trace.py), [System patch builder](../work/coloros17/release-signing/stage-sdk-full-system.py), and [ODM policy builder](../work/coloros17/release-signing/stage-rc9-teegris.py). Firmware packages, generated partition images, handset traces, and private signing keys are stored locally.
