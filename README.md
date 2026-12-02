# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

The latest ColorOS release tested on the handset returned to Download Mode. Its trigger remains unresolved. Labeling `ro.build.version.sdk_full` with the existing `build_prop` type cleared the early `lmkd` abort in the enforcing QEMU comparison. Native ColorOS init also reached `lmkd` when the VM omitted its early Product overlay mounts. Both tests reached later hardware-dependent services. A validated flashable release is still pending.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running those scripts requires locally supplied inputs and toolchains. See the [boot investigation](docs/boot-investigation.md) for the comparison and its limits.
