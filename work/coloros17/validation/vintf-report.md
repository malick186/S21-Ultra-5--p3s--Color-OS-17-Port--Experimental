# ColorOS EU `.203` VINTF compatibility for SM-G998B

The genuine ColorOS metadata failed the official Android `checkvintf` with the verified Samsung `G998BXXSJHZC2` vendor, both with and without the two staged p3s matrices. The captured Android 17 One UI framework passed the same checker against that exact vendor. All checks ran offline with the p3s first API level set to 30. No files were written to the phone.

## Official host-checker results

| Framework and vendor metadata | Verdict | First mismatch | Undeclared HAL instances |
| --- | --- | --- | --- |
| Captured One UI Android 17 and captured p3s vendor | Compatible, exit 0 | None | 0 |
| Captured One UI Android 17 and C2 stock vendor | Compatible, exit 0 | None | 0 |
| Untouched ColorOS and C2 stock vendor | Incompatible, exit 65 | SELinux policy API `30.0` | 60 in 53 packages |
| ColorOS and staged p3s matrices with C2 stock vendor | Incompatible, exit 65 | SELinux policy API `30.0` | 39 in 33 packages |
| ColorOS and staged p3s matrices with captured p3s vendor | Incompatible, exit 65 | SELinux policy API `30.0` | 39 in 33 packages |

The checker reported identical results using the recorded p3s Stability `5.4.304` kernel build configuration and with kernel checks omitted. Those configuration checks compare declared kernel rules. A normal boot still depends on the implemented kernel SELinux policy format and mount capabilities. The host checker supplied no runtime HAL state, and the staged `/apex` directories contained no activated APEX manifests. Read-only filesystem inspection found no `/etc/vintf` in any of the five C2 stock vendor APEX payloads. The donor and captured One UI framework APEX manifests were outside this check. [APEX manifest loading in libvintf](https://android.googlesource.com/platform/system/libvintf/+/main/Apex.cpp)

The initial static comparison counted 52 Samsung or Exynos HAL package names missing from the untouched donor. Stock vendor XML contains all 52. The two staged p3s matrices add declarations for 19. The official checker then identifies the remaining 33 packages as 39 exact HAL instances in either stock or captured vendor. Examples include Samsung fingerprint, face, two-slot SEH radio, and Exynos HWC/configstore services. The full exact instance list is included in `vintf-compatibility-results.json`.

## Isolated declaration checks

| Additional declarations in a disposable copy of the ColorOS, p3s overlay and C2 stock metadata | Official result with the p3s kernel configuration |
| --- | --- |
| SELinux policy API `30.0` | Exit 65. VNDK 30 is absent. The HAL supplement is still required. |
| SELinux policy API `30.0` and all 39 HAL instances | Exit 65. VNDK 30 is absent. |
| SELinux policy API `30.0` and VNDK 30 | Exit 65. The 39 HAL instances remain undeclared. |
| SELinux policy API `30.0`, VNDK 30 and all 39 HAL instances | Exit 0 for the edited XML. |

The C2 vendor manifest declares SELinux policy API `30.0`. The donor framework advertises `31.0` onward. The C2 vendor compatibility matrix also requires VNDK 30, and the donor framework manifest advertises 31, 32, 33 and 34. Static enumeration found no VNDK 30 APEX in the three verified ColorOS core images. The captured One UI control declares both older interfaces. The XML experiment isolates the three failed metadata gates. Genuine support requires a compatible vendor policy and mapping that compile under enforcing checks and fit the p3s kernel, working VNDK 30 libraries and linker namespaces, and verified HAL providers and framework consumers on p3s. [VINTF matching rules](https://source.android.com/docs/core/architecture/vintf/match-rules), [VNDK APEX behavior](https://source.android.com/docs/core/architecture/vndk), [AOSP checker implementation](https://android.googlesource.com/platform/system/libvintf/+/main/check_vintf.cpp)

## Provenance

- Official AOSP Linux x86-64 `checkvintf` from submitted CI build `16968706`, target `aosp_cf_x86_64_only_phone-userdebug`. SHA-256 `6f7601b9409ac5db70d8b05bc98d117fe68456464e710eb2e2964c7edf1325db`. The tool ZIP member was extracted from the public build artifact and ZIP CRC-checked. [AOSP OTA tools artifact](https://ci.android.com/builds/submitted/16968706/aosp_cf_x86_64_only_phone-userdebug/latest/raw/otatools.zip)
- Kernel checks used `5.4.304` and `stability13-kernel/kernel.config`, SHA-256 `fddd29aedb9eaeb3afd8f679f7d0ffb38ad24d10acd094aa5401b0b0d50023a3`, from the build inputs for the exact previous p3s Stability kernel.
- `vintf-stage.py` prepares metadata copies. `vintf-run.sh` invokes the official tool with explicit partition maps. `vintf-probe.py` modifies only separate disposable host roots. `vintf-summarize.py` derives the summary and HAL count reconciliation from tool logs and the inputs. No partition images or existing port inputs were changed.
- `vintf-stock-apex-packages/payload-directory-listings.txt` records read-only `debugfs` output for every stock vendor APEX payload. No image was mounted for this inspection.
