# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

RC8 reached Android init and `lmkd` on the handset with SELinux enforcing. Boot stalled while init waited for Samsung’s TrustZone daemon, which repeatedly exited. RC9 restores the Samsung vendor policy’s property reads for both TrustZone daemons. Handset boot completion remains pending. The phone is back on the verified MonsterROM baseline.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running those scripts requires locally supplied inputs and toolchains. See the [boot investigation](docs/boot-investigation.md) for the comparison and its limits.
