# SM-G998B RC2 kernel and early boot diagnosis

RC2 was installed with matching physical and logical partition readbacks and later appeared in Samsung Download Mode. The first screen diagnostic and RC2 kernel or init logs were unavailable. The exact ARM64 entry and load geometry match the booted p3s control. The changed first-stage fstab and later ColorOS init remain plausible failure points. Samsung bootloader admission for this particular boot image also remains unverified.

## Exact boot comparison

| Observation | Booted One UI control | ColorOS RC2 |
| --- | --- | --- |
| `boot.img` SHA-256 | `31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9` | `a833803fa2a366107df317ec6ae53146e9b8a7458af09dd9b8b9a062d27b1207` |
| ARM64 Image SHA-256 | `fda0d228f943cb38aaba1c488338a8a82d21b60aea80232310663dd3a292f964` | `990c62d2914db89808da0c87bb95ea4fa643424bc851198d07a25dd3551d5296` |
| Image stored / memory size | 28,180,992 / 30,748,672 bytes | Same |
| ARM64 header and first image page | 4,096 bytes, flags `0xA`, text offset 524,288 | Byte-identical |
| Normal / PE entry offset into Image | 25,231,360 / 25,232,208 | Same |
| Compressed generic ramdisk | 698,313 bytes | 699,647 bytes |
| Generic ramdisk `/init` | 1,502,328 bytes, SHA-256 `389d314c35d4d058da8845213191ff1058275fd403809ea2c8b244983825775b` | Byte-identical |

Only the v3 boot header’s ramdisk length changed, at offsets `0xc` and `0xd`. Existing generic CPIO members retain the same modes and bytes. RC2 adds the two fstab copies `fstab.exynos2100` and `first_stage_ramdisk/fstab.exynos2100`. Exact `vendor_boot`, `dtbo`, `vbmeta` and `vbmeta_system` match the previously booted control. The embedded config and 284 early modules match. Either nominal Android header load addresses or the AArch64 text-offset interpretation leave over 1.2 million bytes between the kernel memory end and recorded DTB address. The actual loader-selected addresses require a device observation. [AArch64 boot protocol](https://docs.kernel.org/arch/arm64/booting.html), [Android vendor boot layout](https://source.android.com/docs/core/architecture/partitions/vendor-boot-partitions)

`stext`, `start_kernel`, `selinux_init`, `__bss_start`, `__bss_stop` and `_end` have identical linked addresses. The seven different instruction words in the first 4 KiB of `stext` follow the consistent 4,096-byte relocation of the idmap code. `__primary_switch` and `__cpu_setup` both moved by that amount. The exact Samsung `swapper_pg_dir` symbol stays at `0xffffffc011889000`. All eight entries in the reused DTBO contain `0xffffffc011a11000`. The 1,605,632-byte difference between the DTBO value and the Linux symbol was already present in the successfully booted control, and RC2 adds no change to it. Linux stores that property in the reserved `pa_swapper` crash record. `_einittext` and six kallsyms pointers shift by at most 32 bytes. The inspected Samsung `sec_debug_ksym.c` is a stub that skips DT kallsyms, so the remaining addresses have an unverified firmware use and no established Linux boot use. The identical boot command line includes `panic=0`, which overrides the built-in `CONFIG_PANIC_TIMEOUT=-1`. Samsung’s restart module has explicit `download` and `bootloader` targets. Download Mode alone does not establish that a plain kernel panic occurred.

## Exact first-stage verification behavior

The following ARM64 virtual addresses refer to the extracted static `/init` from the exact control and RC2. They were read with LLVM disassembly and traced through the code references to the embedded strings.

| Address | Observation |
| --- | --- |
| `0x275070` | Unlock-state helper. It looks up `verifiedbootstate` at `0x27508c` and compares the six-byte value to `orange` at `0x2750fc`. |
| `0x2a6ad4` | Separate use of `androidboot.vbmeta.device_state` in the libavb command-line encoder, after selecting `locked` or `unlocked`. |
| `0x2708dc` | Permissive AVB helper. An `orange` state permits verification errors unless `/metadata/gsi/dsu/avb_enforce` exists. |
| `0x2709c0` | AVB handle open path. At `0x270a58` it passes the helper’s flag to the AVB slot verification wrapper. At `0x270a84` it accepts verification error `3` or public key rejection `5` only when that flag is set. |
| `0x270b98` | The loaded top header’s flags are tested. Bit 1 jumps directly to `0x270be0`, sets verification-disabled state `3`, and returns a valid handle without calling the digest verifier at `0x270ba8` and `0x270bbc`. |
| `0x262254` | Exact first-stage message for ignoring a failed mount marked `nofail`. The control used this flag for physical `prism` and `optics`. |
| `0x2632b4`, `0x2661c8`, `0x25f7f4` | Exact failure strings for verity setup, opening the AVB handle and mounting required partitions. |

The earlier running p3s capture returned `verifiedbootstate=orange` and empty `vbmeta.device_state` and `flash.locked`. The exact binary uses `verifiedbootstate`; the other empty properties give no evidence of its unlock gate failing. The reused top VBMeta has algorithm none and flag `2`. If this attempt still delivers `orange`, and the metadata override is absent, the expected first-stage path accepts the unsigned result and takes the flag-2 return before checking the optional digest. Neither prerequisite was measured during failed RC2 boot. The prior One UI fstab had no AVB on the four logical entries. Its physical `prism` and `optics` entries were optional. RC2 makes AVB setup part of all thirteen required logical mounts, meaning a true `AvbHandle` error would now stop first-stage. [AOSP first-stage mount error handling](https://android.googlesource.com/platform/system/core/+/refs/heads/main/init/first_stage_mount.cpp), [AOSP AVB handle for comparison](https://android.googlesource.com/platform/system/core/+/main/fs_mgr/libfs_avb/fs_avb.cpp)

## EROFS format check

The eleven EROFS transfers inherited from RC2 were checked directly from their ZIP Brotli streams. Each full logical size and hash agrees between the RC2 and RC3 receipts. Each starts at logical block zero, and every decoded first page is byte-identical to its underlying input. All have 4,096-byte blocks, compatible bits `0x7`, incompatible bits `0x3`, an LZ4-only algorithm bitmap of `0x1`, no extended superblock slots, and the 14-byte LZ4 configuration with distance 65,535 and a four-block (16 KiB) physical compression cluster. The exact Floppy `113ce9d986f7` EROFS source accepts incompatible mask `0x3`, LZ4 bitmap `0x1` and compression clusters up to 1 MiB. The RC2 embedded config enables the built-in EROFS and LZ4 drivers. [Linux EROFS format](https://raw.githubusercontent.com/torvalds/linux/v5.13/fs/erofs/erofs_fs.h)

Compatible bits `0x7` select the superblock checksum, compact-inode modification times and an xattr name filter. This driver consumes the checksum, uses volume build time for compact inodes and skips the formerly reserved xattr word that carries the name filter. Its checksum calculation matched all eleven superblocks. Every root inode uses the supported inline layout `2` and directory mode `0755`, and each declared filesystem block span fits its image. These tests cover the mount-time format gates. Live p3s filesystem reads and the later mount sequence remain unobserved.

## Diagnostic boundary

The assembled ColorOS root image contains all required post-pivot mount directories. A successful host format check establishes their presence and the filesystem geometry. Runtime filesystem attachment, second-stage `/system/bin/init`, the SELinux policy load and later services remain unmeasured. The 2,921,104-byte second-stage init in the assembled system is byte-identical to the donor’s (`61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc`). It contains `InitFatalReboot`, `androidboot.init_fatal_reboot_target`, `androidboot.init_fatal_panic` and the kernel reboot message. Those strings are absent in the generic `/init`. A second-stage fatal reboot is consistent with the Download Mode observation. The observed mode cannot establish that the second stage was reached. [AOSP init reboot path](https://android.googlesource.com/platform/system/core/+/refs/heads/main/init/reboot_utils.cpp)

The compatible diagnostic base is the p3s patch with enforcing SELinux, the matched Samsung DTB, the existing module set and the established boot container geometry. An isolated measurement with known working One UI logical images and only the patched Image changed would isolate kernel-entry and bootloader admission before exposing ColorOS mount or policy changes. A ColorOS boot attempt needs a first immutable exit marker or captured bootloader text, then the previous console/pmsg records before a subsequent boot overwrites them. The current kernel already enables `CONFIG_PSTORE_RAM`, console and pmsg recording. The most discriminating next evidence is the first stage reached and the first fatal message, with no unrelated hardware firmware change.
