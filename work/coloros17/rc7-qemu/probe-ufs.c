/* Verify that the handset kernel can read an emulated UFS logical unit. */
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static _Noreturn void finish(const char *error)
{
    if (error) perror(error);
    else puts("P3S_UFS_PROBE_OK");
    fflush(NULL);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

int main(void)
{
    if (mount("sysfs", "/sys", "sysfs", 0, NULL)) finish("mount sysfs");
    int driver = open("/sys/bus/pci/drivers/ufshcd/new_id", O_WRONLY | O_CLOEXEC);
    const char id[] = "1b36 0013\n";
    if (driver < 0 || write(driver, id, sizeof(id) - 1) != sizeof(id) - 1)
        finish("bind emulated UFS controller");
    close(driver);
    int info = -1;
    for (unsigned int count = 0; count < 200 && info < 0; ++count) {
        info = open("/sys/class/block/sda/dev", O_RDONLY | O_CLOEXEC);
        if (info < 0) usleep(100000);
    }
    char dev[32] = {0};
    unsigned int major, minor;
    if (info < 0 || read(info, dev, sizeof(dev) - 1) < 1 || sscanf(dev, "%u:%u", &major, &minor) != 2)
        finish("discover UFS logical unit");
    close(info);
    if (mknod("/dev/probe", S_IFBLK | 0400, makedev(major, minor))) finish("make UFS block node");
    int disk = open("/dev/probe", O_RDONLY | O_CLOEXEC);
    const char expected[] = "p3s-qemu-ufs-stage-one";
    char marker[sizeof(expected) - 1];
    unsigned long long capacity;
    if (disk < 0 || ioctl(disk, BLKGETSIZE64, &capacity) || capacity != 1048576 ||
        pread(disk, marker, sizeof(marker), 4096) != sizeof(marker) ||
        memcmp(marker, expected, sizeof(marker))) finish("verify UFS marker");
    finish(NULL);
}
