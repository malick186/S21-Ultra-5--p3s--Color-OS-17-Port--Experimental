/* A freestanding ARM64 init for the VM-only donor mount check. */
#define AT_FDCWD (-100L)
#define READ_ONLY 1L

static long system_call(long number, long first, long second, long third, long fourth, long fifth) {
    register long x8 __asm__("x8") = number;
    register long x0 __asm__("x0") = first;
    register long x1 __asm__("x1") = second;
    register long x2 __asm__("x2") = third;
    register long x3 __asm__("x3") = fourth;
    register long x4 __asm__("x4") = fifth;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return x0;
}

static void message(const char* value) {
    long length = 0;
    while (value[length]) ++length;
    system_call(64, 1, (long)value, length, 0, 0); // write
}

static __attribute__((noreturn)) void finish(const char* result) {
    message(result);
    system_call(142, 0xfee1dead, 0x28121969, 0x4321fedc, 0, 0); // reboot power off
    for (;;) system_call(101, 0, 0, 0, 0, 0);
}

static long open_file(const char* path, long flags) {
    return system_call(56, AT_FDCWD, (long)path, flags, 0, 0);
}

void _start(void) {
    if (system_call(40, (long)"devtmpfs", (long)"/dev", (long)"devtmpfs", 0, 0) < 0)
        finish("P3S_MONSTER_EROFS_FAIL devtmpfs\n");
    long image = open_file("/my_manifest.img", 0);
    long loop = open_file("/dev/loop0", 2);
    if (image < 0 || loop < 0 || system_call(29, loop, 0x4c00, image, 0, 0) < 0)
        finish("P3S_MONSTER_EROFS_FAIL loop attachment\n");
    if (system_call(40, (long)"/dev/loop0", (long)"/mnt", (long)"erofs", READ_ONLY, 0) < 0)
        finish("P3S_MONSTER_EROFS_FAIL mount\n");
    long prop = open_file("/mnt/build.prop", 0);
    char data[64];
    if (prop < 0 || system_call(63, prop, (long)data, sizeof(data), 0, 0) <= 0)
        finish("P3S_MONSTER_EROFS_FAIL donor build.prop\n");
    if (open_file("/mnt/build.prop", 1) != -30) // EROFS
        finish("P3S_MONSTER_EROFS_FAIL write barrier\n");
    finish("P3S_MONSTER_EROFS_OK mounted read-only and read donor build.prop\n");
}
