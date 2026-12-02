/* Hand the measured Android partitions and policy to the shipped second-stage init. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <linux/reboot.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <unistd.h>

static _Noreturn void fail(const char *operation)
{
    fprintf(stderr, "RC7_FIXTURE_ERROR %s: %s\n", operation, strerror(errno));
    syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_RESTART2, "rc7-fixture-error");
    for (;;) pause();
}

static void attach(const char *file, const char *loop)
{
    int image = open(file, O_RDONLY | O_CLOEXEC);
    if (image < 0) fail(file);
    int device = open(loop, O_RDONLY | O_CLOEXEC);
    if (device < 0 || ioctl(device, LOOP_SET_FD, image)) fail(loop);
    close(device);
    close(image);
}

static void bind(const char *file, const char *path)
{
    if (mount(file, path, NULL, MS_BIND, NULL)) fail(path);
}

static void read_value(const char *path, char *data, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t length = fd < 0 ? -1 : read(fd, data, size - 1);
    if (length < 1) fail(path);
    data[length] = 0;
    close(fd);
}

static void observe_product_overlays(void)
{
    FILE *mounts = fopen("/proc/1/mountinfo", "r");
    if (!mounts) fail("open Android init mountinfo");
    pid_t observer = fork();
    if (observer < 0) fail("fork Product overlay observer");
    if (observer > 0) {
        fprintf(stderr, "RC7_FIXTURE_OVERLAYS observer_pid=%ld\n", (long)observer);
        fclose(mounts);
        return;
    }
    char *line = NULL;
    size_t capacity = 0;
    fputs("RC7_FIXTURE_OVERLAYS watching init mountinfo\n", stderr);
    const char *targets[] = {"/product/app", "/product/priv-app", "/product/lib64",
                             "/product/lib", "/product/etc/permissions", "/product/framework"};
    unsigned int seen = 0;
    for (unsigned int attempt = 0; attempt < 95 && seen != 0x3f; ++attempt) {
        rewind(mounts);
        while (getline(&line, &capacity, mounts) >= 0) {
            char target[256], options[256];
            if (!strstr(line, " - overlay overlay-p3s-coloros ") ||
                sscanf(line, "%*u %*u %*s %*s %255s %255s", target, options) != 2 ||
                (strcmp(options, "ro") && strncmp(options, "ro,", 3))) continue;
            for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
                if (!(seen & (1U << i)) && !strcmp(target, targets[i])) {
                    fprintf(stderr, "RC7_FIXTURE_OVERLAYS %s", line);
                    seen |= 1U << i;
                }
            }
        }
        if (seen == 0x3f) break;
        sleep(1);
    }
    fprintf(stderr, "RC7_FIXTURE_OVERLAYS matched_mask=0x%02x\n", seen);
    free(line);
    fclose(mounts);
    _exit(seen == 0x3f ? 0 : 1);
}

static dev_t kernel_dev(const char *path)
{
    char dev[32];
    unsigned int major, minor;
    read_value(path, dev, sizeof(dev));
    if (sscanf(dev, "%u:%u", &major, &minor) != 2) fail(path);
    return makedev(major, minor);
}

static void dm_request(int control, unsigned long request, const char *name,
                       struct dm_ioctl *io, size_t capacity, dev_t source, unsigned long long bytes)
{
    memset(io, 0, capacity);
    io->version[0] = DM_VERSION_MAJOR;
    io->data_size = capacity;
    io->data_start = sizeof(*io);
    io->flags = DM_READONLY_FLAG;
    snprintf(io->name, sizeof(io->name), "%s", name);
    if (request == DM_TABLE_LOAD) {
        struct dm_target_spec *table = (void *)((char *)io + io->data_start);
        char *parameters = (char *)(table + 1);
        io->target_count = 1;
        table->length = bytes / 512;
        memcpy(table->target_type, "linear", sizeof("linear"));
        int count = snprintf(parameters, capacity - sizeof(*io) - sizeof(*table), "%u:%u 0",
                             major(source), minor(source));
        if (count < 0 || (size_t)count >= capacity - sizeof(*io) - sizeof(*table)) fail("format dm-linear target");
        table->next = (sizeof(*table) + count + 1 + 7) & ~7U;
    }
    if (ioctl(control, request, io)) {
        fprintf(stderr, "RC7_FIXTURE_DM ioctl=0x%lx name=%s\n", request, name);
        fail("configure dm-linear mapping");
    }
}

static void mount_image(const char *device, const char *target, const char *type, int dm)
{
    char mapped[96];
    if (dm >= 0) {
        const char *name = !strcmp(target, "/system_root") ? "system" : target + 1;
        unsigned long long capacity;
        struct stat info;
        int source = open(device, O_RDONLY | O_CLOEXEC);
        if (source < 0 || fstat(source, &info) || ioctl(source, BLKGETSIZE64, &capacity) || capacity % 512)
            fail(device);
        close(source);
        union { struct dm_ioctl io; char bytes[512]; } message;
        dm_request(dm, DM_DEV_CREATE, name, &message.io, sizeof(message), 0, 0);
        dm_request(dm, DM_TABLE_LOAD, name, &message.io, sizeof(message), info.st_rdev, capacity);
        dm_request(dm, DM_DEV_SUSPEND, name, &message.io, sizeof(message), 0, 0);
        /* dm_ioctl returns the kernel's packed device number. */
        unsigned int device_number = message.io.dev;
        dev_t dm_device = makedev((device_number >> 8) & 0xfff,
                                  (device_number & 0xff) | ((device_number >> 12) & 0xfff00));
        snprintf(mapped, sizeof(mapped), "/dev/fixture-%s", name);
        if (mknod(mapped, S_IFBLK | 0400, dm_device)) fail(mapped);
        device = mapped;
        fprintf(stderr, "RC7_FIXTURE_DM activated %s\n", name);
    }
    if (mount(device, target, type, MS_RDONLY, !strcmp(type, "ext4") ? "noload" : NULL)) fail(target);
}

static void bind_ufs(void)
{
    static const char id[] = "1b36 0013\n";
    int driver = open("/sys/bus/pci/drivers/ufshcd/new_id", O_WRONLY | O_CLOEXEC);
    if (driver < 0 || write(driver, id, sizeof(id) - 1) != sizeof(id) - 1) fail("bind emulated UFS controller");
    close(driver);
}

static void mount_ufs_image(unsigned int lun, const char *type, const char *target, int dm)
{
    char path[128];
    snprintf(path, sizeof(path), "/sys/bus/scsi/devices/0:0:0:%u/block", lun);
    DIR *blocks = NULL;
    for (unsigned int count = 0; count < 200 && !(blocks = opendir(path)); ++count) usleep(100000);
    if (!blocks) fail(path);
    struct dirent *entry;
    while ((entry = readdir(blocks)) && entry->d_name[0] == '.') {}
    if (!entry || strncmp(entry->d_name, "sd", 2) || strlen(entry->d_name) > 5) fail("discover UFS block device");
    snprintf(path, sizeof(path), "/sys/class/block/%.5s/dev", entry->d_name);
    closedir(blocks);
    dev_t device = kernel_dev(path);
    snprintf(path, sizeof(path), "/dev/ufs-lun%u", lun);
    if (mknod(path, S_IFBLK | 0400, device)) fail(path);
    mount_image(path, target, type, dm);
    fprintf(stderr, "RC7_FIXTURE_SOURCE mounted %s from read-only UFS LUN %u\n", target, lun);
}

static void load_policy(const char *path)
{
    struct stat info;
    int input = open(path, O_RDONLY | O_CLOEXEC);
    if (input < 0 || fstat(input, &info) || info.st_size < 1) fail(path);
    size_t bytes = info.st_size;
    char *data = malloc(bytes);
    if (!data) fail("allocate policy");
    for (size_t offset = 0; offset < bytes;) {
        ssize_t count = read(input, data + offset, bytes - offset);
        if (count < 1) fail(path);
        offset += count;
    }
    int control = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (control < 0 || write(control, data, bytes) != (ssize_t)bytes) fail("load policy");
    close(control);
    close(input);
    free(data);
    fprintf(stderr, "RC7_FIXTURE_POLICY %s %zu bytes\n", path, bytes);
}

int main(void)
{
    if (getpid() != 1) fail("expected PID 1");
    if (mount("proc", "/proc", "proc", 0, NULL) || mount("sysfs", "/sys", "sysfs", 0, NULL) ||
        mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL)) fail("mount early kernel filesystems");
    char command[4096], force[8];
    read_value("/proc/cmdline", command, sizeof(command));
    for (unsigned int index = 0; index < 6; index++) {
        char sysdev[64], node[32];
        snprintf(sysdev, sizeof(sysdev), "/sys/class/block/loop%u/dev", index);
        snprintf(node, sizeof(node), "/dev/loop%u", index);
        if (mknod(node, S_IFBLK | 0600, kernel_dev(sysdev))) fail(node);
    }
    int overlays = strstr(command, " p3s_fixture_donor_overlays=1 ") != NULL;
    int monster = strstr(command, " p3s_fixture_monster=1 ") != NULL;
    int dm = -1;
    if (overlays || monster) {
        if (mknod("/dev/dm-control", S_IFCHR | 0600, kernel_dev("/sys/class/misc/device-mapper/dev")))
            fail("make device-mapper control node");
        dm = open("/dev/dm-control", O_RDWR | O_CLOEXEC);
        if (dm < 0) fail("open device-mapper control node");
    }
    if (monster) {
        bind_ufs();
        mount_ufs_image(0, "erofs", "/system_root", dm);
        mount_ufs_image(1, "erofs", "/vendor", dm);
        mount_ufs_image(2, "erofs", "/product", dm);
        mount_ufs_image(3, "erofs", "/odm", dm);
        mount_ufs_image(4, "erofs", "/my_manifest", dm);
        mount_ufs_image(5, "erofs", "/my_engineering", dm);
        bind("/system_root/system/system_ext", "/system_ext");
        close(dm);
    } else {
        attach("/images/system.img", "/dev/loop0");
        mount_image("/dev/loop0", "/system_root", "erofs", dm);
        attach("/images/system_ext.img", "/dev/loop1");
        mount_image("/dev/loop1", "/system_ext", "erofs", dm);
        attach("/images/product.img", "/dev/loop2");
        mount_image("/dev/loop2", "/product", "erofs", dm);
        if (strstr(command, " p3s_fixture_full_vendor=1 ")) {
            bind_ufs();
            mount_ufs_image(0, "ext4", "/vendor", dm);
        } else {
            attach("/images/vendor.erofs", "/dev/loop3");
            mount_image("/dev/loop3", "/vendor", "erofs", -1);
        }
        attach("/images/odm.img", "/dev/loop4");
        mount_image("/dev/loop4", "/odm", "ext4", dm);
    }
    attach("/images/dev.erofs", "/dev/loop5");
    mount_image("/dev/loop5", "/fixture", "erofs", -1);
    bind("/system_root/system", "/system");
    bind("/system_root/apex", "/apex");
    bind("/system_root/bootstrap-apex", "/bootstrap-apex");
    bind("/system_root/linkerconfig", "/linkerconfig");
    bind("/system_root/init.environ.rc", "/init.environ.rc");
    if (!access("/fixture/candidate-init", F_OK)) bind("/fixture/candidate-init", "/system/bin/init");
    if (!access("/fixture/sdk-full-property-contexts", F_OK)) {
        bind("/fixture/sdk-full-property-contexts", "/system/etc/selinux/plat_property_contexts");
        fputs("RC7_FIXTURE_SOURCE labeled ro.build.version.sdk_full as build_prop\n", stderr);
    }
    if (!access("/fixture/candidate-runtime.apex", F_OK)) {
        bind("/fixture/candidate-runtime.apex", "/system/apex/com.android.runtime.apex");
        fputs("RC7_FIXTURE_SOURCE testing the MonsterROM Runtime APEX in the guest\n", stderr);
    }
    if (!access("/fixture/candidate-liblog.so", F_OK)) {
        bind("/fixture/candidate-liblog.so", "/system/lib64/liblog.so");
        fputs("RC7_FIXTURE_SOURCE testing the MonsterROM logging library in the guest\n", stderr);
    }
    if (!access("/fixture/candidate-lmkd", F_OK)) {
        bind("/fixture/candidate-lmkd", "/system/bin/lmkd");
        fputs("RC7_FIXTURE_SOURCE testing the MonsterROM memory daemon in the guest\n", stderr);
    }
    if (!access("/fixture/logcat-init.rc", F_OK)) {
        bind("/fixture/logcat-init.rc", "/system/etc/init/logd.rc");
        fputs("RC7_FIXTURE_SOURCE added Android log capture to the guest\n", stderr);
    }
    if (overlays) {
        const char *targets[] = {"/my_manifest", "/my_engineering", "/my_carrier", "/my_heytap",
                                 "/my_bigball", "/my_region", "/my_product", "/my_stock"};
        for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) mount_ufs_image(i + 1, "erofs", targets[i], dm);
        close(dm);
    }
    int skip_product_overlays = strstr(command, " p3s_fixture_skip_product_overlays=1 ") != NULL;
    if (overlays && !skip_product_overlays) {
        const char *dirs[] = {"app", "priv-app", "lib64", "lib"};
        for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
            char target[64], lower[512];
            const char *dir = dirs[i];
            snprintf(target, sizeof(target), "/product/%s", dir);
            snprintf(lower, sizeof(lower), "redirect_dir=nofollow,lowerdir=/my_region/%s:/my_product/%s:/my_heytap/%s:/my_stock/%s:/my_engineering/%s:%s",
                     dir, dir, dir, dir, dir, target);
            if (mount("overlay", target, "overlay", MS_RDONLY | MS_NOATIME, lower)) fail(target);
        }
        const char *overlay_dirs[] = {"etc/permissions", "framework"};
        for (size_t i = 0; i < sizeof(overlay_dirs) / sizeof(overlay_dirs[0]); ++i) {
            char target[64], lower[256];
            snprintf(target, sizeof(target), "/product/%s", overlay_dirs[i]);
            snprintf(lower, sizeof(lower), "redirect_dir=nofollow,lowerdir=/my_product/product_overlay/%s:%s",
                     overlay_dirs[i], target);
            if (mount("overlay", target, "overlay", MS_RDONLY, lower)) fail(target);
        }
        fputs("RC7_FIXTURE_SOURCE applied six read-only Product overlays\n", stderr);
    } else if (overlays) {
        fputs("RC7_FIXTURE_SOURCE mounted donor partitions without Product overlays\n", stderr);
    }
    if (mount("tmpfs", "/dev", "tmpfs", MS_NOSUID, "mode=0755,size=128m")) fail("mount dev tmpfs");
    const char *directories[] = {"/dev/block", "/dev/socket", "/dev/dm-user", "/dev/pts"};
    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); i++) {
        if (mkdir(directories[i], 0755)) fail(directories[i]);
    }
    if (mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=0620,ptmxmode=0666"))
        fail("mount devpts for the Android log wrapper");
    /* ptmx must live on /dev so the kernel can find its sibling devpts mount. */
    if (mknod("/dev/ptmx", S_IFCHR | 0666, makedev(5, 2)) || chmod("/dev/ptmx", 0666))
        fail("create /dev/ptmx");
    int ptmx = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (ptmx < 0) fail("open /dev/ptmx");
    close(ptmx);
    const char *nodes[] = {"null", "zero", "kmsg", "random", "urandom", "console"};
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        char source[64], path[64];
        snprintf(source, sizeof(source), "/fixture/%s", nodes[i]);
        snprintf(path, sizeof(path), "/dev/%s", nodes[i]);
        int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
        if (fd < 0) fail(path);
        close(fd);
        bind(source, path);
    }
    read_value("/sys/fs/selinux/enforce", force, sizeof(force));
    if (force[0] != '1') fail("SELinux must start enforcing");
    if (monster || strstr(command, " p3s_fixture_native_policy=1 ")) {
        if (mount("tmpfs", "/second_stage_resources", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                  "mode=0755")) fail("mount Android second-stage resources tmpfs");
        if (strstr(command, " p3s_fixture_observe_product_overlays=1 ")) observe_product_overlays();
        fputs("RC7_FIXTURE_EXEC shipped init selinux_setup enforcing=1\n", stderr);
        execl("/system/bin/init", "/system/bin/init", "selinux_setup", (char *)NULL);
        fail("execute shipped policy setup");
    }
    if (strstr(command, " p3s_fixture_policy=v4 ")) load_policy("/images/v4.policy");
    else if (strstr(command, " p3s_fixture_policy=v5 ")) load_policy("/odm/etc/selinux/precompiled_sepolicy");
    else fail("select a measured policy on the command line");
    read_value("/sys/fs/selinux/enforce", force, sizeof(force));
    if (force[0] != '1') fail("SELinux must still be enforcing");
    int log = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (log >= 0) {
        dprintf(log, "<5>RC7_FIXTURE_EXEC /system/bin/init second_stage enforcing=%c\n", force[0]);
        close(log);
    }
    fflush(stderr);
    execl("/system/bin/init", "/system/bin/init", "second_stage", (char *)NULL);
    fail("execute shipped second-stage init");
}
