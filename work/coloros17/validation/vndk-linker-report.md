# SM-G998B VNDK 30 and native linker compatibility

The prior p3s Android 17 reference supplies a verified VNDK 30 APEX and a dual-architecture Bionic runtime. ColorOS EU `.203` has a VNDK-aware linker configuration and an AArch64-only runtime. Adding the VNDK 30 APEX alone leaves six exact Samsung stock vendor executables without their required ARM32 program interpreter. Those executables include the audio, CAS, Widevine and OMX HAL services. The recorded p3s kernel config has `CONFIG_COMPAT=y` for ARM32 user space.

## Exact input evidence

| Input | Verified finding |
| --- | --- |
| Samsung C2 vendor | `/vendor/default.prop` sets `ro.vndk.version=30`, `ro.bionic.arch=arm64` and `ro.bionic.2nd_arch=arm`. The stock vendor compatibility matrix requires VNDK 30. |
| ColorOS EU `.203` | System build properties declare SDK 37, `ro.treble.enabled=true`, `ro.apex.updatable=true`, LL-NDK API `202604`, and an arm64-only system app ABI. Its runtime APEX has `/bin/linker64` and Bionic under `/lib64/bionic`. The system image and the runtime APEX both lack the ARM32 interpreter. The runtime APEX has no `/lib` directory. |
| Prior p3s Android 17 reference | The exact reconstructed system contains `/system/bin/linker` and `/system/lib/{libc,libdl,libm}.so` links. Its runtime APEX contains a real ELF32 ARM EABI5 `/bin/linker`, an ELF64 AArch64 `/bin/linker64` and both `/lib/bionic` and `/lib64/bionic`, including `libc.so`, `libdl.so` and `libm.so` in each architecture. The reference also advertises arm64-only apps, so app ABI properties alone cannot determine native vendor support. |
| Prior p3s VNDK APEX | `apex_manifest.pb` declares `com.android.vndk.v30`, package version 1. The payload has 286 `.so` entries each in `/lib` and `/lib64`. `/etc` contains the VNDK 30 LL-NDK, core, SP, private and product library lists. The ARM32 `libc.so`, `libm.so` and `libdl.so` appear in the LL-NDK list and are absent from the VNDK payload. The platform runtime supplies these libraries. |

Static inspection of the exact ColorOS runtime `linkerconfig` found `ro.vndk.version`, `ro.product.vndk.version`, `VENDOR_VNDK_VERSION`, `/apex/com.android.vndk.v` and the versioned LL-NDK, VNDK-core and VNDK-SP list names. The donor `/system_ext/oplusex/ld.config.oplus.txt` also refers to versioned `llndk.libraries.${VER}.txt` and `vndksp.libraries.${VER}.txt` in the VNDK APEX. Upstream linkerconfig uses the target vendor property to select `/apex/com.android.vndk.v30/${LIB}` with architecture-specific library directories. This provides evidence for the intended legacy namespace path. Generated linker configuration, APEX activation and actual library loading remain runtime checks. [AOSP linker namespace documentation](https://source.android.com/docs/core/architecture/vndk/linker-namespace), [AOSP VNDK namespace construction](https://android.googlesource.com/platform/system/linkerconfig/+/refs/heads/main/contents/namespace/vndk.cc)

## C2 stock executables requiring the ARM32 linker

A recursive ELF header scan of the exact stock `/vendor/bin` found these six ELF32 files. All six declare `/system/bin/linker` as `PT_INTERP`. The four HAL executables also explicitly depend on `libc.so`, `libm.so` and `libdl.so`.

- `/vendor/bin/boringssl_self_test32`
- `/vendor/bin/hw/android.hardware.audio.service`
- `/vendor/bin/hw/android.hardware.cas@1.2-service-lazy`
- `/vendor/bin/hw/android.hardware.drm@1.3-service.widevine`
- `/vendor/bin/hw/android.hardware.media.omx@1.0-service`
- `/vendor/bin/wvkprov`

A candidate must provide an integrated, compatible ARM32 loader and Bionic runtime with the matching namespace and LL-NDK exports, or compatible replacements for the affected stock executable and service stack. The previous p3s runtime shows a viable architecture layout for comparison. Its 32-bit and 64-bit linker behavior, runtime libraries, exported symbols, APEX keys, filesystem labels, and SELinux policy still require integration testing with the ColorOS framework. The reference’s APEX cannot establish donor trust or compatibility on its own. Verify the active APEX and generated `/linkerconfig/ld.config.txt`, then confirm the affected vendor services start and register on the assembled p3s build. [AOSP VNDK overview](https://source.android.com/docs/core/architecture/vndk)

The prior dual-ABI runtime and ColorOS use different APEX signing identities. The inner and outer `apex_manifest.pb` files are byte-identical across both packages and declare `com.android.runtime` version 1. Both payloads verify with their respective bundled `SHA256_RSA4096` AVB key and have flags 0 and rollback index 0. The bundled key SHA-1 is `d5b7226d2893434282927add44fab971b405586c` for ColorOS and `2597c218aae470a130f61162feaae70afd97f011` for the prior p3s build. The signed ZIP certificates also differ, with an Oplus AndroidTeam certificate for ColorOS and an Android certificate for p3s. The prior APEX therefore fails the same-key requirement for an update under the existing ColorOS preinstalled identity. A rebuilt system with a different preinstalled runtime has its own signing, trust and boot validation requirements. [AOSP APEX signing and updates](https://source.android.com/docs/core/ota/apex#signing-options)

## Fingerprints and scope

| Artifact | SHA-256 |
| --- | --- |
| ColorOS EU `.203` `com.android.runtime.apex` | `f92cbc75018c8620dff83afc47288aa3391f0cbbb1b6578279cd51156dd257d0` |
| Prior p3s reconstructed system image | `084f0f4d59f01702acc8d112b8734b76cf1809a37e337378fdcdf6c8fffececc` |
| Prior p3s `com.android.runtime.apex` | `70b1dd5973d3e40600511e6c0b606f5b6e51a03c17cea7559ccee79b95cf1647` |
| Prior p3s `com.android.vndk.v30.apex` | `189ea2aab862412c0a19e1af811542d8d4051980560cd0c53c6733bcf39e79f5` |

`avbtool verify_image` verified the VNDK payload’s RSA-4096 signature and SHA-256 hashtree with its embedded key. The ZIP `apex_pubkey` SHA-1 matches the AVB public-key fingerprint `db2599ab1b5a306332ec303c74750c73c01a4be7`. All evidence comes from offline reads of the supplied or reconstructed images. No extracted Android binaries were executed.
