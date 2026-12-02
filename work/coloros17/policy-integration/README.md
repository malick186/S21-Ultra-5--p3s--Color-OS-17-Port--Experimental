# SM-G998B enforcing SELinux integration

The exact earlier p3s Android 17 split policy compiles with every assertion enabled. ColorOS EU `.203` still requires a source-level p3s policy port. The kernel backport and the policy source changes address independent requirements.

## Strict compile results

| Framework policy | Vendor policy | Result |
| --- | --- | --- |
| Exact previous p3s One UI | Exact matched previous p3s | Exit 0. All strict assertions passed. |
| Exact previous p3s One UI | Samsung C2 stock | Exit 255 with 295 assertion diagnostics. The diagnostic output identifies 753 distinct implicated allow locations. |
| Exact ColorOS EU `.203` | Samsung C2 stock | Exit 255 with 331 assertions when the exact earlier p3s version 30.0 mappings are included. These include one `neverallowx` assertion. |
| Exact ColorOS EU `.203` | Exact previous p3s | Exit 254. A prior Samsung public policy set excludes the One UI-specific `prophide_stage` identity, which is absent from the donor. |
| Exact ColorOS EU `.203` with one empty absent-type projection | Exact previous p3s | Exit 254. Resolution proceeds to a set of specialized app and sandbox identities at the next unportable public scope. |

Of the 331 assertion diagnostics reported for ColorOS plus stock, 236 originate in the current ColorOS platform, four in current ColorOS system_ext, one in current ColorOS product, and 90 in the older vendor export. The current and older sources both impose real constraints. An example is Samsung's legacy `vold` binder restriction. Its mapped source is current `vold`, while live current platform policy explicitly allows `vold` to call the keystore over Binder. Other conflicts include access to vold metadata by the current APEX daemon, and stock vendor permissions for the Samsung hardware composer and system properties. The earlier matching p3s policy has scoped legacy allow sets for its own app and platform domains. Preserving these constraints in ColorOS needs equivalent, reviewed service and property ownership and explicit identity mappings.

The one experimental policy fragment adds an empty, unlabelable attribute for the One UI `prophide_stage` identity. The original prior vendor references it only as a set exclusion. The exact donor lacks that identity in its CIL and context tables. The experiment leaves the original assertions and access rules intact. The next compiler failure identifies additional legacy grant scopes that require semantics-specific integration. This fragment was used only on the host.

## Binary policy and context checks

The exact prior ODM image contains a version 30 precompiled policy with zero netlink extended-permission entries. Its three policy digest files differ from the files in the exact previous system, system_ext and product. Under standard Android split-policy init, a digest mismatch selects split CIL compilation. The strictly rebuilt earlier source policy is version 31 and carries the netlink capability and 103 netlink extended-permission entries. This explains why inspecting only the ODM fallback is insufficient to establish the active kernel enforcement behavior. A boot on the prior p3s reference does not establish evaluation of the ColorOS netlink rules. [AOSP split-policy init](https://android.googlesource.com/platform/system/core/+/refs/heads/main/init/selinux.cpp)

The libsepol check read 2,534 exact labels from the donor platform, system_ext and product plus Samsung C2 stock vendor file, property, service and hardware-service context texts.

| Binary policy | Contexts rejected |
| --- | --- |
| Exact prior ODM precompiled policy | 1,062 |
| Exact prior p3s split policy, rebuilt in strict mode | 458 |
| ColorOS and Samsung C2 diagnostic split policy with prior mappings | 0 |

The diagnostic binary provides complete context vocabulary for the four checked layers. Its strict assertion failures still prevent release. The separate filesystem audit found standard `system_file` and `system_lib_file` labels in the six donor overlay views.

## Verified p3s HAL declarations

The staged `hal-supplement/system/etc/vintf/compatibility_matrix.p3s-stock-hal.xml` carries 33 unchanged framework HAL elements from the earlier One UI build. Their original version ranges, optional attributes and interface instance declarations cover all 39 C2 stock HAL instances that the ColorOS overlay lacked. Each also has an explicit stock Samsung hardware-service or Binder service context. The generated XML has SHA-256 `7b103ba06ee30a8e9956ce4aa99c60debbadb0e60198bc65b5b37d951d40d30b`. Its provenance records all 39 named contexts.

Official Android `checkvintf` with the 5.4.304 kernel config reports zero missing HAL declarations after adding this supplement. With the original other inputs, SELinux API 30.0 still fails. Adding that declaration to a separate diagnostic copy exposes the remaining VNDK 30 failure. Neither diagnostic declaration is in the staged supplement. HAL registration and service behavior remain runtime checks. The exact ColorOS and Samsung source images were preserved.

## Reproduction files

- `Run-EnforcingPolicyChecks.sh` uses the verified local inputs and compiler. It runs strict compiler validation and preserves the exit status and full verbose diagnostic log.
- `Summarize-CilConflicts.py` attributes both ordinary and extended-permission assertions to their exact policy files and source lines.
- The extraction scripts recover the prior p3s policy or exact donor and stock contexts through read-only image inspection.
- `Check-PolicyContexts.c` and `Audit-PolicyContexts.py` validate full context strings against a specified host policy binary without loading it.
- `Audit-SamsungHalContexts.py` binds the stock VINTF identifiers to their exact named service contexts. `Stage-P3sHalSupplement.py` extracts the source matching declarations and verifies their canonical XML. `Validate-HalSupplement.sh` runs the official host checker on both temporary roots.

No CIL inside any original or candidate partition image was changed. No newly compiled policy was loaded. A reviewed ColorOS policy and the kernel support to enforce it remain release requirements. [AOSP policy build and versioning](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/Android.bp)
