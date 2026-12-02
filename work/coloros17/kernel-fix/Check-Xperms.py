#!/usr/bin/env python3
"""Exercise the backported permission helpers using the actual patched C bodies."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def function(path, name):
    source = path.read_text(encoding="utf-8")
    match = re.search(r"(?ms)^(?:void |" r"static struct extended_perms_decision \*\n)"
                      + re.escape(name) + r"\(.*?^}", source)
    if not match:
        raise ValueError(f"{name} is missing from {path.name}")
    return match.group(0)


HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
#define AVC_EXT_IOCTL 1
#define AVC_EXT_NLMSG 2
#define XPERMS_ALLOWED 1
#define XPERMS_AUDITALLOW 2
#define XPERMS_DONTAUDIT 4
#define AVTAB_XPERMS_ALLOWED 0x0100
#define AVTAB_XPERMS_AUDITALLOW 0x0200
#define AVTAB_XPERMS_DONTAUDIT 0x0400
#define AVTAB_XPERMS_IOCTLDRIVER 0x02
#define AVTAB_XPERMS_IOCTLFUNCTION 0x01
#define AVTAB_XPERMS_NLMSG 0x03
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define pr_warn_once(...) ((void)0)
#define security_xperm_set(bits, value) ((bits)[(value) >> 5] |= 1U << ((value) & 31))
#define security_xperm_test(bits, value) ((bits)[(value) >> 5] & (1U << ((value) & 31)))

struct extended_perms_data { uint32_t p[8]; };
struct extended_perms_decision {
    u8 used, driver, base_perm;
    struct extended_perms_data *allowed, *auditallow, *dontaudit;
};
struct extended_perms {
    uint16_t len;
    u8 base_perms;
    struct extended_perms_data drivers;
};
struct avtab_extended_perms {
    u8 specified, driver;
    struct extended_perms_data perms;
};
struct avtab_node {
    struct { uint16_t specified; } key;
    struct { struct { struct avtab_extended_perms *xperms; } u; } datum;
};
struct avc_xperms_decision_node { struct extended_perms_decision xpd; };
struct avc_xperms_node {
    struct { struct avc_xperms_decision_node *entries; size_t count; } xpd_head;
};
/* Only list iteration is substituted. Lookup and matching use the patched body. */
#define list_for_each_entry(pos, head, unused) \
    for (size_t index = 0; index < (head)->count && \
         ((pos) = &(head)->entries[index]); index++)
"""


CHECKS = r"""
static struct extended_perms_decision decision(u8 base, u8 driver,
                                                struct extended_perms_data *data)
{
    memset(data, 0, 3 * sizeof(*data));
    return (struct extended_perms_decision){0, driver, base, data, data + 1, data + 2};
}

int main(void)
{
    struct avtab_extended_perms ioctl = { .specified = AVTAB_XPERMS_IOCTLFUNCTION, .driver = 0x12 };
    struct avtab_extended_perms nlmsg = { .specified = AVTAB_XPERMS_NLMSG, .driver = 0x12 };
    struct avtab_extended_perms whole = { .specified = AVTAB_XPERMS_IOCTLDRIVER };
    struct avtab_node ioctl_rule = { { AVTAB_XPERMS_ALLOWED }, { { &ioctl } } };
    struct avtab_node nlmsg_rule = { { AVTAB_XPERMS_ALLOWED }, { { &nlmsg } } };
    struct avtab_node whole_rule = { { AVTAB_XPERMS_ALLOWED }, { { &whole } } };
    struct extended_perms_data ioctl_data[3], nlmsg_data[3], wrong_data[3];
    struct extended_perms_decision ioctl_decision = decision(AVC_EXT_IOCTL, 0x12, ioctl_data);
    struct extended_perms_decision nlmsg_decision = decision(AVC_EXT_NLMSG, 0x12, nlmsg_data);
    struct extended_perms_decision wrong_driver = decision(AVC_EXT_NLMSG, 0x13, wrong_data);
    struct extended_perms drivers = {0};

    security_xperm_set(ioctl.perms.p, 0x40);
    security_xperm_set(nlmsg.perms.p, 0x41);
    security_xperm_set(whole.perms.p, 0x12);
    services_compute_xperms_drivers(&drivers, &ioctl_rule);
    services_compute_xperms_drivers(&drivers, &nlmsg_rule);
    assert(drivers.len && drivers.base_perms == (AVC_EXT_IOCTL | AVC_EXT_NLMSG));
    assert(security_xperm_test(drivers.drivers.p, 0x12));

    services_compute_xperms_decision(&ioctl_decision, &ioctl_rule);
    services_compute_xperms_decision(&ioctl_decision, &nlmsg_rule);
    services_compute_xperms_decision(&nlmsg_decision, &ioctl_rule);
    services_compute_xperms_decision(&nlmsg_decision, &nlmsg_rule);
    services_compute_xperms_decision(&nlmsg_decision, &whole_rule);
    services_compute_xperms_decision(&wrong_driver, &nlmsg_rule);
    assert(security_xperm_test(ioctl_data[0].p, 0x40));
    assert(!security_xperm_test(ioctl_data[0].p, 0x41));
    assert(security_xperm_test(nlmsg_data[0].p, 0x41));
    assert(!security_xperm_test(nlmsg_data[0].p, 0x40));
    assert(wrong_driver.used == 0);

    services_compute_xperms_decision(&ioctl_decision, &whole_rule);
    assert(security_xperm_test(ioctl_data[0].p, 0xff));
    nlmsg_rule.key.specified = AVTAB_XPERMS_AUDITALLOW;
    services_compute_xperms_decision(&nlmsg_decision, &nlmsg_rule);
    assert(security_xperm_test(nlmsg_data[1].p, 0x41));
    nlmsg_rule.key.specified = AVTAB_XPERMS_DONTAUDIT;
    services_compute_xperms_decision(&nlmsg_decision, &nlmsg_rule);
    assert(security_xperm_test(nlmsg_data[2].p, 0x41));

    struct avc_xperms_decision_node decisions[] = {{ioctl_decision}, {nlmsg_decision}};
    struct avc_xperms_node cached = {{decisions, ARRAY_SIZE(decisions)}};
    assert(avc_xperms_decision_lookup(0x12, AVC_EXT_IOCTL, &cached) == &decisions[0].xpd);
    assert(avc_xperms_decision_lookup(0x12, AVC_EXT_NLMSG, &cached) == &decisions[1].xpd);
    assert(avc_xperms_decision_lookup(0x13, AVC_EXT_NLMSG, &cached) == NULL);
    puts("SELinux xperms decision and cache-separation checks passed");
    return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="patched p3s kernel source checkout")
    args = parser.parse_args()
    root = args.source / "security/selinux"
    services = root / "ss/services.c"
    functions = [
        function(services, "services_compute_xperms_drivers"),
        function(services, "services_compute_xperms_decision"),
        function(root / "avc.c", "avc_xperms_decision_lookup"),
    ]
    with tempfile.TemporaryDirectory(prefix="p3s-xperms-") as folder:
        raw = Path(folder) / "checks.c"
        binary = Path(folder) / "checks"
        raw.write_text("\n".join((HARNESS, *functions, CHECKS)), encoding="utf-8")
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(raw), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
