/* Generic ARM64 host probe for loading the exact Android policy in the guest kernel. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/reboot.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

static int log_fd = STDOUT_FILENO;

static void report(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vdprintf(log_fd, format, args);
    va_end(args);
}

static _Noreturn void finish(const char *status)
{
    syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_RESTART2, status);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

static _Noreturn void fail(const char *step)
{
    char status[240];
    snprintf(status, sizeof(status), "P3S_QEMU_FAIL: %s: %s", step, strerror(errno));
    report("%s\n", status);
    finish(status);
}

static void expect_file(const char *path, const char *expected)
{
    char value[20];
    int fd = open(path, O_RDONLY);
    if (fd < 0) fail(path);
    ssize_t bytes = read(fd, value, sizeof(value) - 1);
    if (bytes < 0) fail(path);
    close(fd);
    value[bytes] = '\0';
    value[strcspn(value, "\r\n")] = '\0';
    report("P3S_QEMU_READ: %s=%s\n", path, value);
    if (strcmp(value, expected)) {
        errno = EINVAL;
        fail(path);
    }
}

static void verify_policy_state(void)
{
    expect_file("/sys/fs/selinux/enforce", "1");
    expect_file("/sys/fs/selinux/policy_capabilities/netlink_xperm", "1");
    expect_file("/sys/fs/selinux/policy_capabilities/functionfs_seclabel", "1");
}

static void use_guest_log(void)
{
    int channel = open("/system/probe-kmsg", O_WRONLY | O_CLOEXEC);
    if (channel < 0) fail("open labeled guest log");
    log_fd = channel;
}

static void mount_fixture(void)
{
    int fixture = open("/probe-system.erofs", O_RDONLY);
    int loop = open("/dev/loop0", O_RDONLY);
    if (fixture < 0 || loop < 0 || ioctl(loop, LOOP_SET_FD, fixture)) fail("bind the read-only guest loop image");
    if (mount("/dev/loop0", "/system", "erofs", MS_RDONLY, NULL)) fail("mount the guest test system");
    close(loop);
    close(fixture);
}

#ifdef P3S_PROPERTY_TEST
#include "qemu-property-area-test.h"
#endif

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "second_stage")) {
        use_guest_log();
        report("P3S_QEMU_SECOND_STAGE: pid=%d\n", getpid());
        if (getpid() != 1) {
            errno = EINVAL;
            fail("second-stage guest process is not PID 1");
        }
        verify_policy_state();
#ifdef P3S_PROPERTY_TEST
        verify_property_areas();
#endif
        finish("P3S_QEMU_SECOND_STAGE_PASS");
    }
    report("P3S_QEMU_INIT\n");
    if (mount("sysfs", "/sys", "sysfs", 0, NULL)) fail("mount sysfs");
    if (mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL)) fail("mount selinuxfs");
    mount_fixture();
    use_guest_log();
#ifdef P3S_PROPERTY_TEST
    prepare_property_filesystem();
#endif
    expect_file("/sys/fs/selinux/enforce", "1");
    expect_file("/sys/fs/selinux/policyvers", "31");

    struct stat st;
    int policy = open("/sepolicy", O_RDONLY);
    if (policy < 0 || fstat(policy, &st) || st.st_size < 1) fail("open policy fixture");
    char *data = malloc(st.st_size);
    if (!data) fail("allocate policy bytes");
    size_t consumed = 0;
    while (consumed < (size_t)st.st_size) {
        ssize_t count = read(policy, data + consumed, st.st_size - consumed);
        if (count <= 0) fail("read policy fixture");
        consumed += count;
    }
    int load = open("/sys/fs/selinux/load", O_WRONLY);
    if (load < 0) fail("open SELinux load endpoint");
    ssize_t loaded = write(load, data, consumed);
    if (loaded < 0 || (size_t)loaded != consumed) fail("install exact version 31 policy");
    report("P3S_QEMU_POLICY_LOADED: %zd exact bytes\n", loaded);
    verify_policy_state();
    report("P3S_QEMU_PASS\n");
    char label[256] = "";
    if (getxattr("/system/bin/init", "security.selinux", label, sizeof(label) - 1) < 0) {
        report("P3S_QEMU_FIXTURE_LABEL_UNREADABLE: %s\n", strerror(errno));
    } else {
        report("P3S_QEMU_FIXTURE_LABEL: %s\n", label);
    }
    report("P3S_QEMU_EXEC: /system/bin/init second_stage\n");
    execl("/system/bin/init", "/system/bin/init", "second_stage", (char *)NULL);
    fail("execve /system/bin/init second_stage");
}
