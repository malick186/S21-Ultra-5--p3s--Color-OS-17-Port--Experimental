# ColorOS 17 candidate for Galaxy S21 Ultra SM-G998B

The candidate uses the Samsung Exynos p3s base `G998BXXSJHZC2` and OnePlus 15 ColorOS release `CPH2747_17.0.1.203(EX01)`. This evidence archive is for review and contains no recovery installer. The full partition images remain in the local workspace at the project-relative locations in `assembled-component-plan.json`.

## Host validation

- The combined policy originally produced 331 strict SELinux assertion diagnostics. The revised split policy compiles with all assertions enabled. Its audit records 48,689 removed ordinary grants, two removed extended ioctl grants, zero added grants, and 2,534 accepted context labels.
- The kernel build configuration forces SELinux enforcing. The installed ODM policy binary uses version 31 and has zero permissive domains. All three policy-selection digests match the system, system_ext and product partitions.
- The isolated policy checks preserved 110 launch and storage grants across 27 init service transitions and 27 additional service and property grants. Several optional hardware paths remain untested on a running candidate.
- Android's VINTF checker returned `COMPATIBLE` for the rebuilt assembly. The 13-partition allocation, including planned AVB overhead, fits the measured Samsung super geometry in AOSP liblp.
- The rebuilt boot image and DTBO refer to the same linked kernel. The DTBO readback verified 72 symbol fields across eight overlays and confirmed that every other byte was preserved.

## Signing status

The exact stock recovery from the C2 firmware contains Samsung OTA certificates. Both saved custom recoveries contain the public AOSP test certificate and a LineageOS certificate. The local search found no recovery-trusted owner certificate and matching signing identity.

The release still needs the selected owner recovery signer, verified acceptance of the owner boot-chain identity, and a release-signed runtime APEX with activation verified on the phone. The current assembled runtime APEX uses disposable host build keys. The candidate was never booted on the phone. The read-only device check reported stock Android 15 build `G998BXXSJHZC2` and `Enforcing`.
