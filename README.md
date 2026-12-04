# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

RC9 reaches ColorOS Home on the SM-G998B with SELinux enforcing. Handset tests verified touch, lock and wake, Wi-Fi, LTE packet data, two-way SIM calls, speaker audio, Classic Bluetooth A2DP, and front and rear still capture through the separate RC9 Camera app. Native ColorOS Camera and VoLTE remain unresolved.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running the scripts requires locally supplied inputs and toolchains. See the [verified RC9 fixes](docs/rc9-verified-fixes.md), [earlier handset checkpoint](docs/rc9-handset-checkpoint.md), and [boot investigation](docs/boot-investigation.md).
