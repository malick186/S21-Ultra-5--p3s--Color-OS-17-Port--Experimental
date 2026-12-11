# ColorOS 17 port for Galaxy S21 Ultra (SM-G998B)

Experimental source and research for running ColorOS 17.0.1.203 on the Exynos Galaxy S21 Ultra, device codename `p3s`. The working handset baseline is MonsterROM on the Samsung C2 bootloader.

## Current status

RC10 r2 consolidates the installed ColorOS handset checkpoint with SELinux enforcing. It adds the charging indicator and animation repair, the SMS startup and destination fixes, the Mali external-buffer import repair, and the media buffer policy update. A self-addressed plain SMS sent and returned to Google Messages on Jazz SIM 1.

Earlier handset tests verified touch, lock and wake, Wi-Fi, LTE packet data, two-way SIM calls, speaker audio, Classic Bluetooth A2DP, and front and rear still capture through the separate RC9 Camera app. Native ColorOS Camera and reliable VoLTE remain open.

The project source covers firmware inspection, boot and recovery diagnostics, partition assembly, owner signing, and offline validation. Running the scripts requires locally supplied inputs and toolchains. See the [RC10 r2 checkpoint](docs/rc10-r2-checkpoint.md) and the [full development history](docs/port-development-history.md).
