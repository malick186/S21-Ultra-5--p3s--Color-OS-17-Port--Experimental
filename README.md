# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

The latest ColorOS release tested on the handset returned to Download Mode. Its trigger remains unresolved. The enforcing QEMU experiments reproduce an early `lmkd` crash, while the measured MonsterROM control starts the same memory-event library without a reported `lmkd` abort during the observation window. The most recent native ColorOS init test loaded SELinux policy and then stopped when init could not find `overlay_remounter`. A validated flashable release is still pending.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running those scripts requires locally supplied inputs and toolchains. See the [boot investigation](docs/boot-investigation.md) for the comparison and its limits.
