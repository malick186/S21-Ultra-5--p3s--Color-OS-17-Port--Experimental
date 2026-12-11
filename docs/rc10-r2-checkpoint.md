# RC10 r2 for Galaxy S21 Ultra

RC10 r2 consolidates the installed ColorOS partitions on the Exynos Galaxy S21 Ultra SM-G998B, codename `p3s`, measured on December 11, 2026. The installer uses the exact MonsterROM C2 baseline and TWRP with the matching owner certificate.

| Partition | Changes carried in the consolidated ZIP |
| --- | --- |
| System | SMS initialization fallback, SMS destination preservation, charging indicator and cable-insertion animation repair |
| Vendor | Samsung Mali external-buffer import compatibility repair |
| ODM | Media extractor and Codec2 shared-buffer access policy |

The other eleven installer partitions match the [original RC10 checkpoint](rc10-checkpoint.md). Those partitions preserve the earlier RC9 boot, display, input, sensor, media, camera, connectivity and IMS work.

### Verification

- TWRP verified the signed individual updates and their readbacks. Android sent a plain SMS on Jazz SIM 1 and the self-addressed message returned to Google Messages. The user confirmed the charging indicator and insertion animation.
- The VP9 surface and AAC decoding probes reached end of stream. App-specific playback with sound, reliable VoLTE and Wi-Fi Calling remain open.
- All 14 installer images match the phone's partition sizes and hashes. The read-only check reported SELinux Enforcing, and the packaged ODM passed the enforcing policy gate.
- The full ZIP passed independent owner-signature verification and payload readback. The consolidated release was verified offline. The installer write set excludes userdata and metadata.
- Standby probes, temporary Battery Saver and display settings, and the temporary SMS test app are outside the firmware archive.

The [release receipt](rc10-r2-release-receipt.json) records the ZIP checksum, owner certificate fingerprint, and partition hashes. See the [handset measurements](rc10-r2-handset-partitions.txt), [consolidation recipe](../work/coloros17/release-signing/build-rc10-r2.py), and [development history](port-development-history.md#9-rc10-maintenance-and-r2-consolidation).

The public release publishes source, evidence and the checksum receipt. The single owner-signed firmware ZIP is kept with the local build artifacts. Rebuilding uses locally supplied firmware images, the project toolchain, and the owner's signing material.
