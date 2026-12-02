# ColorOS 17 RC2 for the SM-G998B

RC2 targets the unlocked Exynos Galaxy S21 Ultra with bootloader `G998BXXSJHZC2` revision 19. The phone remains on stock Android 15 after the successful data-preserving C2 restore. RC2 was built and checked offline.

## Boot changes

Samsung rejected the first build's owner AVB public key and requested DEBUG_VBMETA approval. The later metadata-only retry also returned to Download Mode. Its screen and available logs did not establish the cause of that second failure.

RC2 uses the two exact VBMeta images, vendor boot image, and DTBO from the configuration previously verified booting this handset. That configuration disables Android Verified Boot checks. The recovery ZIP is signed with the owner's certificate. The normal boot image uses the same embedded AVB footer key and layout as the successful control.

The normal boot image contains the patched enforcing kernel and two ColorOS fstab overrides in its generic ramdisk. Android loads the generic ramdisk after the vendor ramdisk. This allows the 13 ColorOS logical mount entries to take effect while preserving the vendor ramdisk, its 284 ABI-matched kernel modules, and its device-tree data. The fstab points to the previously booted VBMeta path and retains the stock `/data`, `/metadata`, and `/keyrefuge` entries. [Android vendor boot documentation](https://source.android.com/docs/core/architecture/partitions/vendor-boot-partitions)

The reused DTBO retains the control's Samsung crash-debug fields. Linux uses one of those addresses when recording crash metadata. Crash capture with the revised kernel remains unverified.

## Validation

- Android's boot image tools independently unpacked RC2. The embedded kernel configuration forces SELinux enforcing. The installed policy uses version 31 and has zero permissive domains. All three policy selection digests matched the exact owner system and retained partitions.
- All 11 EROFS images passed read-only checks. Android's VINTF checker returned `COMPATIBLE`. The rebuilt archive retains the 13 original logical payloads and verifies the five physical images.
- The installer checks the precise stock boot, vendor boot, and DTBO hashes plus the owner-enabled recovery and its bootstrap VBMeta before the first write. It checks each written partition by SHA-256.

RC2's bootloader acceptance, Android first boot, and live SELinux status still need handset validation. The exact stock C2 restore remains the tested way back after a failed install that has changed the logical partitions.
