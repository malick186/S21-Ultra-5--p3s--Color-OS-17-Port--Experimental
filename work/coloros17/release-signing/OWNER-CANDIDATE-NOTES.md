# ColorOS 17 for the Galaxy S21 Ultra SM-G998B

This is the historical record for the failed owner-VBMeta candidate. The replacement is ColorOS 17 RC2, with separate boot notes and a new archive checksum.

This recovery build uses ColorOS `CPH2747_17.0.1.203(EX01)`, Samsung bootloader `G998BXXSJHZC2` revision 19, and the Exynos `p3s` partition layout. The installer checks the exact unlocked handset, owner recovery and bootstrap VBMeta before changing partitions. It expects OrangeFox with ZIP signature verification enabled.

## Owner recovery

`S21-Ultra-SM-G998B-owner-recovery-AP.tar` contains the owner-enabled OrangeFox recovery and its matching signed VBMeta. In Samsung Download Mode use this archive in Odin's **AP** field with **Auto Reboot** and **Re-Partition** unchecked. Keep other firmware fields empty. After PASS and with USB connected, hold **Volume Down + Side** until the screen goes black, then immediately switch to **Volume Up + Side** to boot into OrangeFox. Starting stock Android first can restore Samsung recovery. The failure rollback at this stage is `SM-G998B-G998BXXSJHZC2-stock-recovery-vbmeta-AP.tar`, which restores the exact stock pair.

The owner OTA certificate SHA-256 over DER is `98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57`. The public certificate accompanies the archive. The private signing material remains in the ACL-restricted workspace key directory.

Live OrangeFox verified the owner-signed test ZIP and rejected the tampered copy. The first install attempt stopped because recovery processes still had files open on Vendor. After the temporary Samsung authentication services were stopped, Vendor and ODM unmounted normally and the print-only updater completed over sideload. These tests did not write ColorOS partitions.

## ColorOS build scope

The final candidate SELinux policy compiles strictly with zero permissive domains, and the kernel forces enforcing mode. Android's VINTF checker passes with the owner-signed runtime APEX. Both owner AVB tables carry flags zero. The Samsung bootloader stays unlocked, and its reported Verified Boot state is orange. Adding an OTA certificate to OrangeFox changes which ZIP signatures recovery recognizes.

The signed ROM ZIP is 8,011,864,047 bytes. Its current SHA-256 is `34d4fb76651d780909c4b8b46c8191fe076106543e0f0737cf4fefc0dd4176f0`. Installer revision 2 passes partition lengths as 4 KiB block counts to avoid integer overflow in OrangeFox. All 18 payloads passed decompressed readback, and were preserved byte for byte across the installer repair. The new whole-file signature passed a separate OpenSSL check against the owner certificate.

OrangeFox installed the owner-signed ROM on the handset and reported successful partition verification. Its boot, vendor_boot, DTBO, VBMeta and recovery hashes were also read back over USB. Samsung then rejected the archive's owner boot key during normal startup and requested approval for DEBUG_VBMETA. The owner certificate is still valid for OrangeFox ZIP verification.

With the owner's approval, a separate retry wrote the previously used verification-disabled C2 VBMeta pair only. The handset returned to Download Mode before Android ADB became available. Live ColorOS boot and SELinux status remain unverified. The archive linked above still contains the signed VBMeta pair Samsung rejected.

After the ROM is installed, the rollback needs the exact C2 firmware for the changed boot and logical partitions. The recovery-only rollback package restores recovery and VBMeta.

The owner-approved stock restore subsequently completed with the exact C2 firmware and HOME_CSC payloads. Live ADB confirmed stock Android 15 build `G998BXXSJHZC2`, SELinux enforcing, and existing credential-encrypted user data available and unlocked. The flasher skipped userdata and misc, and the restore used no factory reset or repartition.
