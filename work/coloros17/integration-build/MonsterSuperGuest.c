/* Exercise the exact Android updater against a disposable sparse loop device. */
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef DONOR_START_SECTOR
#define DONOR_START_SECTOR 19909632LL
#define DONOR_BYTES 434176
#define RETAIN_MANIFEST 0
#endif

static void stop_guest(const char *message) {
    puts(message);
    fflush(stdout);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

static void require(int condition, const char *stage) {
    if (!condition) {
        fprintf(stderr, "P3S_MONSTER_SUPER_FAIL %s\n", stage);
        stop_guest("Guest check stopped");
    }
}

static uint32_t read_le32(const unsigned char *bytes) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void start_dm_request(struct dm_ioctl *request, size_t size) {
    memset(request, 0, size);
    request->version[0] = DM_VERSION_MAJOR;
    request->data_size = size;
    request->data_start = sizeof(*request);
    strcpy(request->name, "monster_super");
}

static void map_super(void) {
    require(mkdir("/dev/mapper", 0755) == 0, "create mapper directory");
    require(mknod("/dev/mapper/control", S_IFCHR | 0600, makedev(10, 236)) == 0, "create mapper control");
    require(symlink("/dev/mapper/control", "/dev/device-mapper") == 0, "link Android mapper control");
    int control = open("/dev/mapper/control", O_RDWR);
    require(control >= 0, "open mapper control");
    struct dm_ioctl request;
    start_dm_request(&request, sizeof(request));
    require(ioctl(control, DM_DEV_CREATE, &request) == 0, "create mapped super");
    struct {
        struct dm_ioctl request;
        struct dm_target_spec target;
        char parameters[64];
    } table;
    start_dm_request(&table.request, sizeof(table));
    table.request.target_count = 1;
    table.target.length = 11744051200LL / 512;
    table.target.next = sizeof(table.target) + sizeof(table.parameters);
    strcpy(table.target.target_type, "striped");
    // A single stripe preserves sector addresses and supplies the handset's 512 KiB I/O hint.
    strcpy(table.parameters, "1 1024 7:0 0");
    require(ioctl(control, DM_TABLE_LOAD, &table) == 0, "load aligned device table");
    start_dm_request(&request, sizeof(request));
    require(ioctl(control, DM_DEV_SUSPEND, &request) == 0, "activate mapped super");
    close(control);
    FILE *sysfs = fopen("/sys/block/dm-0/dev", "r");
    unsigned int major_id, minor_id;
    require(sysfs && fscanf(sysfs, "%u:%u", &major_id, &minor_id) == 2, "read mapper device number");
    fclose(sysfs);
    require(mknod("/dev/block/by-name/super", S_IFBLK | 0600, makedev(major_id, minor_id)) == 0,
            "create aligned super device");
    require(mknod("/dev/block/dm-1", S_IFBLK | 0600, makedev(major_id, minor_id + 1)) == 0,
            "precreate guest donor device without ueventd");
    int super = open("/dev/block/by-name/super", O_RDONLY);
    unsigned int minimum_io = 0;
    require(super >= 0 && ioctl(super, BLKIOMIN, &minimum_io) == 0 && minimum_io == 524288,
            "verify handset-compatible minimum I/O size");
    close(super);
}

static void check_layout(int disk, const char *path) {
    int fixture = open(path, O_RDONLY);
    unsigned char expected[4096], actual[4096];
    ssize_t size = read(fixture, expected, sizeof(expected));
    require(fixture >= 0 && size > 0, "read metadata fixture");
    close(fixture);
    uint32_t expected_header = read_le32(expected + 8);
    uint32_t tables = read_le32(expected + 44);
    require(expected_header >= 128 && expected_header + tables == (size_t)size, "expected table dimensions");
    static const off_t slots[] = {12288, 143360};
    for (size_t i = 0; i < sizeof(slots) / sizeof(*slots); ++i) {
        require(pread(disk, actual, sizeof(actual), slots[i]) == sizeof(actual), "read device metadata");
        uint32_t actual_header = read_le32(actual + 8);
        printf("%s slot %zu header=%u table=%u\n", path, i, actual_header, read_le32(actual + 44));
        if (read_le32(actual + 44) != tables) {
            printf("DIFFERING_METADATA_HEX ");
            size_t end = actual_header + (size_t)read_le32(actual + 44);
            for (size_t offset = 0; offset < end && offset < sizeof(actual); ++offset) printf("%02x", actual[offset]);
            putchar('\n');
        }
        require(memcmp(actual, "0PLA", 4) == 0 && actual_header >= 128 &&
                actual_header <= sizeof(actual) - tables && read_le32(actual + 44) == tables, "actual table dimensions");
        const unsigned char *actual_table = actual + actual_header;
        const unsigned char *expected_table = expected + expected_header;
        require(memcmp(actual + 80, expected + 80, 48) == 0, "table descriptors");
        if (memcmp(actual_table, expected_table, tables) != 0) {
            for (size_t offset = 0; offset < tables; ++offset) {
                if (actual_table[offset] != expected_table[offset]) {
                    printf("table difference at %#zx actual=%02x expected=%02x\n",
                           offset, actual_table[offset], expected_table[offset]);
                }
            }
            require(0, path);
        }
        require(actual_header == expected_header && memcmp(actual, expected, size) == 0,
                "byte-exact serialized metadata and checksums");
        printf("%s metadata header bytes expected=%u actual=%u\n", path, expected_header, actual_header);
    }
}

static void update(const char *package) {
    fflush(NULL);
    pid_t child = fork();
    require(child >= 0, "start isolated updater");
    if (child == 0) {
        execl("/update-binary", "update-binary", "3", "1", package, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, package);
}

static void publish_mapper_uuid(void) {
    require(mkdir("/dev/block/mapper", 0755) == 0 && mkdir("/dev/block/mapper/by-uuid", 0755) == 0,
            "create Android mapper UUID directory");
    pid_t publisher = fork();
    require(publisher >= 0, "start guest mapper link publisher");
    if (publisher != 0) return;
    for (unsigned int retry = 0; retry < 200; ++retry) {
        FILE *uuid_file = fopen("/sys/block/dm-1/dm/uuid", "r");
        if (uuid_file) {
            char uuid[129];
            int fields = fscanf(uuid_file, "%128[0-9a-fA-F-]", uuid);
            fclose(uuid_file);
            if (fields == 1 && strlen(uuid) == 36) {
                char link[175];
                snprintf(link, sizeof(link), "/dev/block/mapper/by-uuid/%s", uuid);
                _exit(symlink("/dev/block/dm-1", link) == 0 ? 0 : 1);
            }
        }
        usleep(10000);
    }
    _exit(1);
}

static void check_payload(int disk) {
    int donor = open("/donor.img", O_RDONLY);
    require(donor >= 0, "open expected donor image");
    const off_t extent = DONOR_START_SECTOR * 512LL;
    for (size_t offset = 0; offset < DONOR_BYTES; offset += 4096) {
        unsigned char actual[4096], expected[4096];
        require(read(donor, expected, sizeof(expected)) == sizeof(expected), "read guest reference donor image");
        require(pread(disk, actual, sizeof(actual), extent + offset) == sizeof(actual), "read written donor extent");
        require(memcmp(actual, expected, sizeof(actual)) == 0, "compare donor extent to exact image");
    }
    close(donor);
    puts("P3S_GUEST_DONOR_MATCH");
}

int main(void) {
    require(mknod("/dev/loop0", S_IFBLK | 0600, makedev(7, 0)) == 0, "create loop device");
    require(mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)) == 0, "create null device");
    require(mknod("/dev/urandom", S_IFCHR | 0444, makedev(1, 9)) == 0, "create entropy device");
    require(mkdir("/dev/block", 0755) == 0 && mkdir("/dev/block/by-name", 0755) == 0, "make device namespace");
    require(mount("proc", "/proc", "proc", 0, NULL) == 0, "mount proc");
    require(mount("sysfs", "/sys", "sysfs", 0, NULL) == 0, "mount sysfs");
    int disk = open("/super", O_RDWR);
    int loop = open("/dev/loop0", O_RDWR);
    require(disk >= 0 && loop >= 0 && ftruncate(disk, 11744051200LL) == 0, "size sparse disk");
    require(ioctl(loop, LOOP_SET_FD, disk) == 0, "attach sparse disk");
    require(ioctl(loop, LOOP_SET_BLOCK_SIZE, 4096) == 0, "set handset-compatible logical block size");
    map_super();
    static const off_t extents[] = {2048, 13093888, 17661952, 19901440,
#if RETAIN_MANIFEST
                                    19909632,
#endif
    };
    const char sentinel[] = "Existing MonsterROM extent";
    for (size_t i = 0; i < sizeof(extents) / sizeof(*extents); ++i) {
        require(pwrite(disk, sentinel, sizeof(sentinel), extents[i] * 512) == sizeof(sentinel), "write guest sentinel");
    }
    check_layout(disk, "/baseline.table");
    publish_mapper_uuid();
    update("/add.zip");
    check_layout(disk, "/delta.table");
    check_payload(disk);
    update("/rollback.zip");
    check_layout(disk, "/baseline.table");
    for (size_t i = 0; i < sizeof(extents) / sizeof(*extents); ++i) {
        char data[sizeof(sentinel)];
        require(pread(disk, data, sizeof(data), extents[i] * 512) == sizeof(data) &&
                memcmp(data, sentinel, sizeof(data)) == 0, "retained extent sentinel");
    }
    stop_guest("P3S_MONSTER_SUPER_OK exact updater add and rollback");
}
