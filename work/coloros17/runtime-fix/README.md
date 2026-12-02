# SM-G998B ARM32 runtime and VNDK 30 integration

The rebuilt ColorOS `.203` runtime payload preserves 27 original entries and adds seven ARM32 entries from the verified p3s Android 17 runtime. EROFS extraction checked the original data and symlink targets, numeric ownership, permissions, and SELinux labels. The donor’s AArch64 loader and libraries, `linkerconfig`, and APEX manifests remain byte-identical. The additions supply the ARM32 interpreter and its matched Bionic libraries for Samsung’s six stock ARM32 vendor executables.

## Verified host results

- `payload-v2/readback.json` identifies the rebuilt EROFS payload and every preserved or added entry. `payload-v2/apex_payload.img` is the unsigned input for `sign-runtime.py`.
- `signed-fixture-v3/signed-readback.json` records a successful RSA-4096 AVB signature and full SHA-256 hashtree verification, a verified APK v3 container signature, the stored 4 KiB-aligned payload, and the unchanged manifests. This fixture used disposable keys for offline integration checks. A release needs its own stable, separate payload and container keys and a verified parent system image. [AOSP APEX signing](https://source.android.com/docs/core/ota/apex#signing-options)
- `smoke-v3/console.txt` records the successful local ARM32 smoke program. Under QEMU, the candidate `/system/bin/linker` loaded Bionic and called `getpid`, `write`, `dlerror`, and `cos`.
- `arm32-dependencies-v3.json` records 113 reachable ARM32 ELF files, 2,547 strong versioned Bionic imports, and zero unresolved declared shared objects or Bionic imports. `stock-link-only/status.txt` records six successful runs of the candidate Android linker’s `--list` mode against the exact stock binaries using explicit host library paths. That mode exits after the dependency listing, before the vendor service entry point. [AOSP Bionic linker](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker_main.cpp)
- `system-stage/system-ARM32-additions.tar` contains 18 exact prior p3s ARM32 system libraries and five `/system` symlinks. `system-stage/stage.json` records all their hashes or link targets and file metadata. The tar uses PAX `SCHILY.xattr.security.selinux` to carry the SELinux labels.

## Integration scope

The intended `system` file paths are in `system-stage/stage.json`. The APEX payload belongs in `system:system/apex/com.android.runtime.apex` after signing with the final factory-module keys. Exactly one factory runtime APEX entry should remain in the rebuilt system. The verified original p3s VNDK 30 APEX remains at `validation/platform-probe/prior-verified/com.android.vndk.v30.apex`. Add that signed archive to `system_ext:apex/com.android.vndk.v30.apex`. Its SHA-256 is `189ea2aab862412c0a19e1af811542d8d4051980560cd0c53c6733bcf39e79f5`.

The donor already contains legacy VNDK namespace code. This pass kept its linker configuration inputs and Samsung’s existing `ro.vndk.version=30` contract. Android must activate both factory APEX packages and generate the runtime linker namespaces on the assembled phone image before the six services can be tested. The QEMU checks used explicit library paths. They establish native linkage in the host fixture and leave binder registration, graphics and audio driver behavior, SELinux enforcement, and optional ARM32 crash debugging for integration testing. [AOSP linker namespaces](https://source.android.com/docs/core/architecture/vndk/linker-namespace)

The original donor and Samsung images remain unchanged. No phone writes were performed.

## Owner-signed factory APEX

`sign-runtime.py` accepts an RSA-4096 AVB private key in PEM and a separate APK container private key in unencrypted PKCS#8 DER with its matching PEM X.509 certificate. It confirms that the two public signing keys differ and that the container key matches the supplied certificate. The signer uses fixed archive metadata and the pinned manifest digest as the AVB hashtree salt. It verifies the payload signature and hashtree with the supplied AVB key, verifies the APK v3 signature against the supplied certificate, and reads back the stored 4 KiB-aligned payload and both unchanged manifests. The receipt contains only public-key digests and image hashes.

`Stage-OwnerRuntimeSystemPlan.py` pins the signing receipt to the verified donor APEX shell and multilib EROFS source. It checks the complete assembled V4 system hash from the component plan and verifies that the V4 filesystem carries the previous host fixture APEX. The new plan replaces that one factory APEX while retaining the assembled install-time policy, init and HAL changes. The EROFS readback then checks the complete file inventory including metadata and hardlinks.

Run the existing VINTF checker and `Verify-FinalPolicySelection.py --fixtures` against the rebuilt system and the unchanged V4 system_ext and ODM files. This verifies the exact owner-key staging assembly and leaves APEX activation under Android boot for device validation.

Two owner-key signing runs produced identical APEX SHA-256 `2c0d86017f4675898e56d4b8dd840262a70cca65daa1b34a781405d32dc9d5f6`. The rebuilt `owner-system/system.host-fixture.erofs` has SHA-256 `f381ffee4f613fd317f0b20fb053f19ebc2abb94d8e84e583c5737e2e14058b1` and contains that exact APEX. EROFS readback checked all 3,434 entries and recorded only the APEX replacement. The assembled VINTF result was `COMPATIBLE`, and all three precompiled-selection digests selected the expected strict V4 policy. The owner system directory contains the raw image, exact readback, VINTF log and selection receipt.
