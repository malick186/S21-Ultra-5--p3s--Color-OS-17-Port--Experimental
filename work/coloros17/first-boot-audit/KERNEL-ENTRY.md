# SM-G998B kernel entry and early hardware checks

The owner-signed attempt ended at Samsung's `DEBUG_VBMETA` approval screen. A later retry changed both VBMeta partitions and also returned to Download Mode. Its screen error and kernel logs were unavailable. The retry retained the newly packaged boot, vendor boot and DTBO images. Its USB mode alone cannot distinguish another bootloader rejection from a kernel reset.

## Exact kernel and module comparison

The candidate uses the same resolved and embedded Floppy kernel configuration as the previously booted RC1. Its ARM64 Image header and entry branch match the exact RC1 bytes. The entry branch targets `stext` at the same linked address. `start_kernel` and `selinux_init` retain their linked addresses. Cross-disassembly of the first 4 KiB of `stext` shows seven instruction-word changes, all due to the linked identity-map section moving by 4 KiB. The four branch targets still resolve to the same named routines `el2_setup`, `set_cpu_boot_mode_flag`, `__cpu_setup` and `__primary_switch`. The candidate still forces SELinux enforcing and includes diagnostic pstore. `kernel-fdt-provenance.json` records the exact boot Image and entry values, and the two `*-entry.disassembly.txt` files record the instructions.

| Vendor boot source | Early modules | Built-in CRC imports | Module provider CRC imports | Kernel module incompatibilities |
| --- | ---: | ---: | ---: | ---: |
| Known-booted Floppy RC1 | 284 | 14,259 | 2,148 | 0 |
| Flashed ColorOS | 284 | 14,259 | 2,148 | 0 |
| Samsung C2 stock paired with the Floppy candidate | 274 | 12,200 | 1,674 | 274 modules |

The candidate reuses the exact 284 RC1 module files and keeps every one of the 11,962 built-in export records. Every stock module carries Samsung 5.4.242 vermagic and requires `module_layout` CRC `0x1e5b7ab7`. Floppy 5.4.304 exports `0xad6a832b`. Between stock and RC1, 243 corresponding module names have different bytes, 31 are stock-only, 41 are RC1-only and no module files are byte-identical. A transport or fstab change cannot repair that dependency. `early-module-comparison.json` records each rejected import and the full module inventory.

## Device-tree provenance

The RC1 and flashed vendor boot contain the same 393,944-byte Samsung DTB table, SHA-256 `ec2f7fce40033e12d2f59412ddbb45d5dc5672147ee6ee18c0ffd84a69a1d852`. Stock C2 contains a 389,940-byte table with a different digest. The source-built host `libfdt` applied all eight candidate overlays to the known booted base. Against the corresponding RC1 tree, each merged result changes only the nine linked crash-debug address properties. Stock DTBO also applies to the RC1 base under `libfdt`, changing the same nine properties and six charging values. All eight stock DTBO entries encode their nonzero custom selector cells in the opposite byte order from RC1 under the table reader. The actual Samsung selector behavior requires a device observation. Pairing the full stock base and stock DTBO changes 545 to 604 merged properties against the RC1 result. The differences include reserved memory, IOMMU, regulator and panel properties.

In the retained Linux source, `drivers/samsung/debug/sec_debug_base.c` reads `swapper_pg_dir`, adds `kaslr_offset()`, converts the virtual address to a physical address, and writes it to a reserved crash record. The source review found no Linux consumer that dereferences this stored value. The other eight `kallsyms` properties have no direct match in the inspected Linux drivers and ARM64 code. This establishes the observed Linux use. Samsung firmware readers of those properties remain unverified. The modular crash driver cannot directly reference `swapper_pg_dir` or `init_mm` through existing exports. A narrow built-in helper returning `__pa_symbol(swapper_pg_dir)` plus a matched rebuilt `sec_debug.ko` could remove this particular Linux module's reliance on the FDT value if stock overlay compatibility becomes necessary. That would leave firmware crash-metadata compatibility as a separate requirement.

## Minimum diagnostic boundary

Keep the tested 284 early modules and matching RC1 base DTB with the patched enforcing kernel. Retain the linked DTBO for the candidate unless evidence identifies it as the partition the bootloader rejected. A stock vendor boot swap introduces 274 known module failures and a broad hardware-description change. The policy should stay at version 31 with both `netlink_xperm` and `functionfs_seclabel` active. The existing harness passed the patched netlink permissions and ioctl cache separation checks. The strict policy has zero permissive domains and 102 netlink message permission records. Using the unpatched kernel would lose those checks even if pre-userspace boot succeeded.

An isolated later control can minimize the vendor boot packaging delta by keeping the known-booted RC1 vendor boot and placing the replacement fstab only in generic boot, if the actual Samsung ramdisk composition and first-stage fstab order are verified. That still needs measured Samsung admission for the boot metadata and the linked DTBO before it can test Android. If an authorized control reaches the kernel, record the first bootloader screen message and pstore or console before any stock restore. For now the verified handset state is restored stock Android 15 with user 0 unlocked.
