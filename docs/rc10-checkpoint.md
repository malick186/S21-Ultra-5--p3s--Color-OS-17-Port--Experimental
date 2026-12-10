# RC10 handset checkpoint

RC10 consolidates the ROM partitions installed on the Exynos Galaxy S21 Ultra SM-G998B (`p3s`) on December 10, 2026. The phone booted to ColorOS with SELinux enforcing. The 14 installer partition entries match the handset readback by byte count and SHA-256.

- The build carries forward the installed boot and setup repairs, touchscreen and Side-key changes, display geometry and blur, sensor and brightness updates, fingerprint enrollment and unlock, media and Bluetooth A2DP, Exynos camera support, dual-SIM configuration, LTE data, and the Samsung IMS and radio bridge work.
- The standalone RC9 Camera passed front and rear still capture in handset tests. The native ColorOS Camera remains incomplete.
- The installed IMS build catches the local tone initialization failure and preserves the real Active and Disconnected events. The tone initializer can still hold the callback thread for about 20 seconds. Sustained VoLTE with a correct connected screen and clean hangup was not established. Wi-Fi Calling and inbound SMS still require validation.
- The experimental tone worker was saved locally after its DEX round-trip check failed. RC10 contains the measured installed tone-initializer build.
- The installer uses the existing exact MonsterROM C2 baseline and owner-trusted TWRP. Its write set excludes userdata and metadata. It has not been newly flashed as a consolidated ZIP. Device-local state such as settings, installed user apps, and KernelSU modules is outside the ROM snapshot.

The [development history](port-development-history.md) records the boot trials, failed approaches, tested fixes, and remaining work. The [release receipt](rc10-release-receipt.json) contains the owner signing certificate fingerprint, ZIP checksum, and partition hashes. The [handset measurements](rc10-handset-partitions.txt) and [RC10 build recipe](../work/coloros17/release-signing/build-rc10-handset.py) document how the release was assembled.

The public repository follows the project's existing source and evidence publication layout. The single owner-signed firmware ZIP is preserved locally alongside the hashed images and build inputs.
