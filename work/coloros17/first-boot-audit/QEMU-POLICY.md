# RC3 and RC4 enforcing kernel smoke test

Both exact release kernels reached PID 1 in a local one-vCPU ARM64 QEMU `virt` guest. Both accepted the 2,026,273-byte V4 binary policy with SHA-256 `2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85`. Both re-executed the same static test program as PID 1 using `/system/bin/init second_stage`. Each guest read `enforce=1`, `netlink_xperm=1`, and `functionfs_seclabel=1` before and after exec and emitted the explicit `P3S_QEMU_SECOND_STAGE_PASS` reboot marker.

| Kernel | SHA-256 | After the second-stage exec |
| --- | --- | --- |
| RC3 | `990c62d2914db89808da0c87bb95ea4fa643424bc851198d07a25dd3551d5296` | KernelSU recognized the exec and logged policy hiding and SID activity. The synthetic process reached its passing result. |
| RC4 | `b51524d8b537f5e06caf5dd69620efd884b9a5dd0bdf2d7350347715a428a49a` | No KernelSU or policy-hiding lines appeared. The synthetic process reached its passing result. |

The host used QEMU 8.2.2 extracted into `qemu-work`, Neoverse-N1 CPU emulation, no virtual network, and ordinary virtual serial console output. The generic VM omits only the Samsung secure-monitor initcall `exynos_kernel_text_info` through its kernel command line. A one-vCPU run without that omission reached the function and faulted on its Samsung-facing SMC. The tests used the release kernel bytes and a minimal guest filesystem. The executable had the `init_exec` label and the read-only guest EROFS image supplied the correct console log node label. These tests measure Linux policy and the synthetic PID 1 re-exec on generic virtual hardware. The real ColorOS init, Samsung bootloader and handset peripherals were outside the setup.

The passing logs are `rc3-qemu-policy-verified-stage.log` and `rc4-qemu-policy-verified-stage.log`. To repeat in WSL with the existing extracted QEMU dependencies, set `project` to the absolute Linux path of `work/coloros17` and run the local harness.

```bash
P3S_QEMU_TEST_TAG=verified-stage \
P3S_QEMU_EXTRA_CMDLINE=initcall_blacklist=exynos_kernel_text_info,exynos_kernel_text_info.cfi_jt \
  bash "$project/first-boot-audit/Run-QemuPolicy.sh" "$project" rc4
```
