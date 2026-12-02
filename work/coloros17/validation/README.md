# ColorOS 17 compatibility for the Galaxy S21 Ultra

Target **SM-G998B (Exynos, p3s)** on Samsung `G998BXXSJHZC2`. Donor **OnePlus 15 EU ColorOS 17.0.1.203**, Android 17, SDK 37. All changes and checks in this pass took place on the host. The Samsung stock installation was left in place. [OnePlus donor release](https://community.oneplus.com/thread/2266198511584280578)

## Release status

A flashable ROM remains blocked by first-stage mount behavior, enforcing SELinux, vendor library access, and Samsung hardware services. The checker rejected the original donor with the stock vendor. The staged p3s VINTF matrices resolved 19 Samsung and Exynos package declarations.

| Check | Result |
| --- | --- |
| Exact dynamic partition sizes | liblp allocated and independently read back all 13 partitions inside stock geometry. The contents require 9,553,793,024 bytes and leave 2,186,063,872 bytes in `group_basic`. The fixture held only metadata. |
| Donor filesystem | All eleven donor EROFS files match their OTA SHA-256 hashes and passed a full-data read and decompression. They use up to four 4 KiB compression blocks per cluster. The stock kernel supports one block. The previously tested p3s Android 17 kernel supports the donor’s larger clusters in source. Both stock ext4 images also passed read-only filesystem checks. |
| First-stage mounts | The donor defines nine overlay rows, a separate `system_ext`, and eight auxiliary mounts. Six overlay rows add content in this OTA, one includes only its base directory, and two point to absent source and target directories. The earlier p3s kernel lacks the donor’s `userxattr` OverlayFS option. |
| Official VINTF | The captured One UI Android 17 framework passed with the exact stock vendor. The ColorOS candidate with the p3s matrix overlay failed on SELinux policy API 30.0 and 39 HAL instances across 33 package names. Isolated declaration tests also exposed the VNDK 30 requirement. |
| SELinux policy | The donor lacks a 30.0 mapping and its three policy digests differ from the hashes needed by stock’s precompiled policy. The host built version 31 diagnostic policies with legacy AOSP and earlier p3s mappings. All kept unsupported `netlink_xperm` rules. Strict compilation failed in all three cases with 322, 326 and 330 neverallow diagnostics, respectively. |
| VNDK 30 and ARM32 | ColorOS lacks both the VNDK 30 APEX and the ARM32 Bionic runtime. Six executables in stock vendor request the missing `/system/bin/linker`, including Android audio and media HALs. The exact earlier One UI p3s build supplies both Bionic architectures and a dual-ABI VNDK 30 reference. Their integration into ColorOS still requires APEX activation and vendor linkage checks. |
| Verified boot and recovery | All eleven donor AVB hashtrees verified with the original donor descriptors and keys. Samsung’s stock descriptors cover the original Samsung bytes. The hybrid needs verification metadata and a recovery path for its own boot and partition images. The original One UI p3s archive passed both TWRP and OrangeFox. |

## Evidence and reproduction

- `kernel-mount.md` identifies the exact earlier Android 17 p3s boot components, their provenance, the donor mount contract and remaining verified-boot checks.
- `vintf-report.md` and `vintf-compatibility-results.json` contain the official checker controls and the exact HAL instances. XML-only experiments are diagnostic. Their results do not establish runtime compatibility.
- `vndk-linker-report.md` records the six Samsung executable paths and the donor and p3s runtime differences confirmed from the exact binaries.
- `super-geometry.json` records exact logical and physical sizes, aligned extents, the independent liblp readback, and the remaining capacity.
- `donor-overlay-precedence.json` records donor precedence and checks every referenced directory and its immediate children. The one duplicate child is `/product/framework/oat`. Read-only listings of both `oat/arm64` branches found four OPPO camera compiled files in the auxiliary source and twelve IMS and telephony compiled files in base product, with no duplicate file names. A static merge must preserve both branches with their labels and attributes.
- `policy-probe.json` records the enforcing-policy diagnostic, the older mappings tested, and a readback of the policy binary’s netlink features.
- `input-verification.json` records the exact source image checks and remaining trust and activation checks.

The included scripts run host-side checks against the locally staged inputs. They read partition images or create disposable diagnostics. This bundle contains no partition payloads, recovery installer, signing material, or compiled policy.

## Integration gates

The next build needs a compatible p3s kernel and enforcing ColorOS/Samsung policy, an active VNDK 30 and ARM32 Bionic runtime with the expected vendor linker namespaces, and a verified p3s early-mount configuration. The nine overlays must preserve the donor’s precedence and file metadata. HAL declarations need matching providers and framework clients. Only then can a recovery candidate be finalized against its exact image geometry and verified-boot metadata and be tested for first boot and device functions. [Android SELinux policy compatibility](https://source.android.com/docs/security/features/selinux/compatibility) · [Android VINTF matching rules](https://source.android.com/docs/core/architecture/vintf/match-rules)
