# RC6 enforcing property-area policy

RC5 stopped in PID 1 during property-area initialization. The same kernel and V4 policy reproduced a failure after successful SELinux labelling, when `ftruncate` tried to size property areas with the reassigned labels. The property storage path opens the file, applies its label, sizes the area and maps it shared read/write. Tests of the exact kernel hook established that this descriptor-based truncate and shared mapping require the file `read` and `write` rights restored here. [AOSP Bionic property-area sequence](https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/system_properties/prop_area.cpp)

Readback of the four active property context sources matched the assembled system, system extension, product and vendor images byte-for-byte. Their registered labels intersected two V4 policy conflicts for PID 1. Ten active modern labels inherited an obsolete Android 30 core classification. Fifteen active Samsung property labels lacked the current vendor ownership classification. The earlier working p3s sources provide direct classification evidence for both sets.

V5 preserves the original Android 30 core classification under a separate compatibility attribute so the legacy assertions keep their scope. The current platform sees the migration-adjusted core membership and the verified vendor/public ownership labels. The resulting CIL compiles with the original platform, system extension and product assertions unchanged.

The complete before/after binary comparison expands the effective access vectors to concrete types. V5 restores 50 rights from V4, `init` file `read` and `write` for the 25 named property labels. It makes no other effective permission change. All 2,534 measured labels are valid. Both policies have zero permissive domains and the same concrete type and class identities, binary version 31 and all 102 netlink extended-permission rules.

## Verified files

| Role | Relative path | SHA-256 |
| --- | --- | --- |
| V5 precompiled binary | `v5-final/policy` | `b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95` |
| Canonical vendor public CIL | `v5-ownership-classified/plat_pub_versioned.cil` | `5418620a26fcbe0b278e79b71d033e9e2c2c94c418e526a91589fec2c98b9fef` |
| Canonical ODM CIL | `odm_sepolicy.v5.cil` | `7d2315760e674cd65b0dacc8df4be19a325e7bed96e9bdcf0568c4e60760d939` |

The exact 25 areas are listed in `v5-ownership-classified/property-plan.json`. `v5-final/property-policy-proof.json` records the 50 additions and an empty removal set. `v5-final/input-diff-proof.json`, `vendor-public.diff` and `odm-source.diff` identify the two changed compiler inputs. The other eight CIL inputs and compiler executable match V4. The three precompiled-policy selection stamps derive from unchanged system, system extension and product inputs. `Build-StrictPropertyPolicy.sh` reproduces the policy and receipts with the pinned workspace inputs.
