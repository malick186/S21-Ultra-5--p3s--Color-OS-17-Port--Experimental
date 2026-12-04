/* Register the standard Bluetooth Audio provider in the stock ARM32 audio HAL. */

typedef unsigned int size_t;

extern void *dlopen(const char *name, int flags);
extern void *dlsym(void *handle, const char *name);
extern int __android_log_print(int priority, const char *tag, const char *format, ...);
#ifdef RC9_AIDL_COMPATIBILITY
extern int __android_log_error_write(int tag, const char *subtag, int uid, const char *data, unsigned int length);
extern void abort(void) __attribute__((noreturn));
extern int __android_log_vprint(int priority, const char *tag, const char *format, __builtin_va_list args);
extern _Bool _ZN7android4base10WriteFullyENS0_11borrowed_fdEPKvj(int fd, const void *data, size_t size);
#endif

enum { RTLD_NOW = 2, LOG_INFO = 4, LOG_WARN = 5, LOG_FATAL = 7 };

/* Storage and alignment of std::__1::string in the audited ARM32 libc++. */
typedef struct {
    unsigned int words[3];
} AndroidString;

_Static_assert(sizeof(void *) == 4 && sizeof(AndroidString) == 12, "Requires the RC9 ARM32 audio ABI");

typedef void (*StringInit)(AndroidString *, const char *, size_t);
typedef void (*StringDestroy)(AndroidString *);
typedef int (*RegisterService)(const AndroidString *, const AndroidString *, const AndroidString *);
typedef void (*JoinThreadpool)(void);

static const char tag[] = "RC9BluetoothAudio";
static const char join_symbol[] = "_ZN7android8hardware17joinRpcThreadpoolEv";
static const char registrar_symbol[] = "_ZN7android8hardware40registerPassthroughServiceImplementation"
        "ERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_S9_";
static const char string_init_symbol[] = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcj";
static const char string_destroy_symbol[] = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev";
static const char descriptor[] = "android.hardware.bluetooth.audio@2.1::IBluetoothAudioProvidersFactory";
static const char instance[] = "default";

static void register_bluetooth_audio(void *hidl) {
    void *cplusplus = dlopen("libc++.so", RTLD_NOW);
    RegisterService register_service = (RegisterService)dlsym(hidl, registrar_symbol);
    StringInit init_string = cplusplus ? (StringInit)dlsym(cplusplus, string_init_symbol) : 0;
    StringDestroy destroy_string = cplusplus ? (StringDestroy)dlsym(cplusplus, string_destroy_symbol) : 0;
    if (!register_service || !init_string || !destroy_string) {
        __android_log_print(LOG_WARN, tag, "Standard Bluetooth Audio registration symbols are unavailable");
        return;
    }

    AndroidString interface_name = {{0}};
    AndroidString service_name = {{0}};
    init_string(&interface_name, descriptor, sizeof(descriptor) - 1);
    init_string(&service_name, instance, sizeof(instance) - 1);
    int result = register_service(&interface_name, &interface_name, &service_name);
    destroy_string(&service_name);
    destroy_string(&interface_name);
    __android_log_print(result == 0 ? LOG_INFO : LOG_WARN, tag, "Bluetooth Audio 2.1 registration result=%d", result);
}

__attribute__((visibility("default")))
void _ZN7android8hardware17joinRpcThreadpoolEv(void) {
    void *hidl = dlopen("libhidlbase.so", RTLD_NOW);
    JoinThreadpool join = hidl ? (JoinThreadpool)dlsym(hidl, join_symbol) : 0;
    if (!join || join == _ZN7android8hardware17joinRpcThreadpoolEv) {
        __android_log_print(LOG_WARN, tag, "The original audio HAL threadpool entry point is missing");
        return;
    }
    register_bluetooth_audio(hidl);
    join();
}

#ifdef RC9_AIDL_COMPATIBILITY
/* Preserve the fast-message queue diagnostics from the newer provider's ABI. */
__attribute__((visibility("default")))
void _ZN7android8hardware7details5checkEbPKc(_Bool condition, const char *message) {
    if (!condition) {
        __android_log_print(LOG_FATAL, "FMQ", "Check failed: %s", message);
        abort();
    }
}

__attribute__((visibility("default")))
void _ZN7android8hardware7details13errorWriteLogEiPKc(int event_tag, const char *info) {
    __android_log_error_write(event_tag, info, -1, 0, 0);
}

typedef struct {
    const char *data;
    size_t size;
} AndroidStringView;

_Static_assert(sizeof(AndroidStringView) == 8, "Requires the ARM32 string_view ABI");

__attribute__((visibility("default"), noreturn))
void _ZNSt3__122__libcpp_verbose_abortEPKcz(const char *format, ...) {
    __builtin_va_list args;
    __builtin_va_start(args, format);
    __android_log_vprint(LOG_FATAL, tag, format, args);
    __builtin_va_end(args);
    abort();
}

__attribute__((visibility("default")))
_Bool _ZN7android4base15WriteStringToFdENSt3__117basic_string_viewIcNS1_11char_traitsIcEEEENS0_11borrowed_fdE(
        AndroidStringView content, int fd) {
    return _ZN7android4base10WriteFullyENS0_11borrowed_fdEPKvj(fd, content.data, content.size);
}
#endif
