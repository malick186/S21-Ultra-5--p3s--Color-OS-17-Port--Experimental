# ColorOS 17 RC7 runtime audit for SM-G998B

## Framework zygote mismatch

The exact RC6 Vendor image supplies `ro.zygote=zygote64_32` in `/vendor/default.prop`. The ColorOS System image supplies `init.zygote64.rc` and `init.zygote32.rc` and imports `init.${ro.zygote}.rc` before starting `zygote`. The mixed-ABI zygote service file is absent. Both the ColorOS framework and the earlier Android 17 control advertise a 64-bit app ABI. Samsung's ARM32 HAL executables have a separate runtime and VNDK 30 libraries.

The exact ColorOS init ELF has Build ID `3c420063f9c1903352b0980cb44689a5` and SHA-256 `61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc`. Its retained symbols resolve `PropertyInit()` calling `PropertyLoadBootDefaults()` at `0x10c134`. `PropertyLoadBootDefaults()` loads the `/vendor/default.prop` literal at `0x104a54` and calls `load_properties_from_file()` at `0x104a6c`. The V5 binary policy permits `vendor_init` to set this `dalvik_config_prop` property. The verified RC6 BOOT ramdisk carries no copy of the property, and the inspected System, System_ext, Vendor build, ODM and Product build properties carry no replacement. [Android property loading](https://android.googlesource.com/platform/system/core/+/refs/heads/main/init/property_service.cpp#1153)

The rebuilt Vendor image selects `zygote64` in that one property file. Three trailing spaces preserve the file length and Android's property reader strips them. Direct readback confirmed that only ext4 data block 6551 changed. The file kept its original inode metadata and SELinux label, and the image kept the exact V5 SELinux Vendor bridge and Samsung's VNDK 30 setting. `e2fsck`, AOSP AVB hash-tree verification, and the full Brotli round trip passed. The handset log leaves the cause and timing of the RC6 reboot unresolved. This fix addresses the specific zygote configuration defect visible in the delivered images. Vendor image verification

## Additional checks

- All 77 V5 access vectors tested for 11 early boot property handshakes passed, including TEE service readiness, `apexd.status`, KeyMint module hash readiness, BPF, casefolding, and on-device signing. Property permission results
- The 45 factory APEX containers have unique module names. The five uncompressed bootstrap candidates have aligned stored images, matching inner and outer manifests, matching embedded and container public keys, and independently verified AVB hash trees. The audit checks the candidate `com.android.virt` even though early activation depends on the device's AVF configuration. Factory APEX results
- The official VINTF checker accepted exact RC6 partition declarations plus the factory APEX fragments in a fixture with all 45 modules marked active. It loaded the synthesized active list and read `com.android.virt`'s manifest from the extracted payload. This is a check of compatibility declarations. VINTF checker log
- The exact 32-bit and 64-bit Samsung BoringSSL self-tests both exited successfully in ARM emulation with the signed runtime's linkers and Bionic, plus exact VNDK 30 `libcrypto` and `libc++`. The host command supplied those ABI-specific paths explicitly. Android's generated namespaces and hardware operation still require a live test. Crypto self-test results

The donor also tries to set ownership of `/sys/kernel/security/safesetid/uid_allowlist_policy` during `post-fs-data`. The RC6 kernel disables `CONFIG_SECURITY_SAFESETID`, so that optional command will lack its endpoint. Its use by the booted framework remains unverified. No handset actions were performed for this audit.
