# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

The latest RC9 handset checkpoint reaches the ColorOS setup wizard on the SM-G998B. Touch and buttons respond after the SurfaceFlinger fix. Setup is blocked at Wi-Fi with Airplane mode off. ColorOS Home and live SELinux status have yet to be confirmed on this checkpoint. The build retains the enforcing policy used by the preceding handset tests. The owner-signed Wi-Fi diagnostic is ready for its first handset test.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running the scripts requires locally supplied inputs and toolchains. See the [latest handset checkpoint](docs/rc9-handset-checkpoint.md) and [boot investigation](docs/boot-investigation.md).
