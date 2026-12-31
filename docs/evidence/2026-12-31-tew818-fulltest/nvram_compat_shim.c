/*
 * Flat-file NVRAM compatibility shim for Tenda/Broadcom user-space stacks
 * whose libnvram opens /dev/nvram and uses the kernel driver's mmap/ioctl
 * protocol.  Under qemu-user there is no such driver; this preload replaces
 * the exported nvram_* (and bcm_nvram_* aliases) with a key=value store that
 * reads rootfs-provided defaults and an optional runtime overlay.
 *
 * Runtime-assisted harness code.  It is not used by static analysis and it
 * does not claim to reproduce the target's real NVRAM persistence semantics.
 *
 * Build (freestanding, no libc):
 *   arm-linux-gnueabi-gcc -O2 -fPIC -shared -nostdlib -fno-builtin \
 *     -fno-stack-protector -fno-tree-loop-distribute-patterns \
 *     -march=armv5te -mfloat-abi=soft -o libnvram_shim.so nvram_compat_shim.c
 */
typedef unsigned int u32;
typedef int s32;
typedef unsigned char u8;

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_CREAT         0x40
#define O_APPEND        0x400

#define NR_read         3
#define NR_write        4
#define NR_close        6
#define NR_openat       322

#define FILE_CAP        131072
#define VAL_CAP         2048
#define VAL_RING        8

static u8 filebuf[FILE_CAP];
static u8 valbuf[VAL_RING][VAL_CAP];
static int valring;

static inline s32 syscall4(s32 n, s32 a, s32 b, s32 c, s32 d)
{
    register s32 r0 __asm__("r0") = a;
    register s32 r1 __asm__("r1") = b;
    register s32 r2 __asm__("r2") = c;
    register s32 r3 __asm__("r3") = d;
    register s32 r7 __asm__("r7") = n;
    __asm__ volatile("svc 0"
                     : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r7)
                     : "memory");
    return r0;
}

static s32 xopenat(const char *path, int flags, int mode)
{
    return syscall4(NR_openat, AT_FDCWD, (s32)path, flags, mode);
}

static s32 xread(int fd, void *buf, int n)
{
    return syscall4(NR_read, fd, (s32)buf, n, 0);
}

static s32 xwrite(int fd, const void *buf, int n)
{
    return syscall4(NR_write, fd, (s32)buf, n, 0);
}

static s32 xclose(int fd)
{
    return syscall4(NR_close, fd, 0, 0, 0);
}

static u32 s_strlen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int s_equal(const u8 *a, const char *b, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (a[i] != (u8)b[i])
            return 0;
    }
    return 1;
}

static int load_file(const char *path, u8 *buf, int cap)
{
    int fd, total = 0;
    if (cap <= 0)
        return -1;
    fd = xopenat(path, O_RDONLY, 0);
    if (fd < 0)
        return -1;
    while (total < cap) {
        int n = xread(fd, buf + total, cap - total);
        if (n <= 0)
            break;
        total += n;
    }
    xclose(fd);
    return total;
}

/* Parse NUL-separated or newline-separated "key=value" entries. */
static char *lookup(const u8 *data, int len, const char *key)
{
    int i = 0;
    u32 klen = s_strlen(key);
    int found = 0;
    u8 *dst = valbuf[valring];

    if (!key || !klen)
        return 0;
    if (len >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf)
        i = 3;

    while (i < len) {
        int ks, ke, vs, ve, vlen, j;
        while (i < len && (data[i] == 0 || data[i] == '\n' ||
                           data[i] == '\r' || data[i] == ' ' ||
                           data[i] == '\t'))
            i++;
        if (i >= len)
            break;
        if (data[i] == '#') {
            while (i < len && data[i] != 0 && data[i] != '\n')
                i++;
            continue;
        }
        ks = i;
        while (i < len && data[i] != '=' && data[i] != 0 &&
               data[i] != '\n' && data[i] != '\r')
            i++;
        if (i >= len || data[i] != '=') {
            while (i < len && data[i] != 0 && data[i] != '\n')
                i++;
            continue;
        }
        ke = i++;
        vs = i;
        while (i < len && data[i] != 0 && data[i] != '\n' && data[i] != '\r')
            i++;
        ve = i;

        if ((u32)(ke - ks) == klen && s_equal(data + ks, key, klen)) {
            vlen = ve - vs;
            if (vlen > VAL_CAP - 1)
                vlen = VAL_CAP - 1;
            for (j = 0; j < vlen; j++)
                dst[j] = data[vs + j];
            dst[vlen] = 0;
            found = 1;
        }
    }

    if (found) {
        char *out = (char *)dst;
        valring = (valring + 1) % VAL_RING;
        return out;
    }
    return 0;
}

static char *shim_get(const char *key)
{
    int n;
    char *v;
    if (!key || !*key)
        return 0;
    n = load_file("/dev/nvram", filebuf, FILE_CAP);
    if (n > 0) {
        v = lookup(filebuf, n, key);
        if (v)
            return v;
    }
    n = load_file("/etc/nvram_defaults.txt", filebuf, FILE_CAP);
    if (n > 0) {
        v = lookup(filebuf, n, key);
        if (v)
            return v;
    }
    return 0;
}

char *nvram_get(const char *key)
{
    return shim_get(key);
}

char *bcm_nvram_get(const char *key)
{
    return shim_get(key);
}

char *nvram_xfr(const char *key)
{
    return shim_get(key);
}

int nvram_init(void)
{
    return 0;
}

int bcm_nvram_init(void)
{
    return 0;
}

static int shim_set(const char *key, const char *value)
{
    int fd;
    static const char eq[] = "=";
    static const char nul = 0;
    if (!key || !*key)
        return -1;
    if (!value)
        value = "";
    fd = xopenat("/dev/nvram", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0)
        return -1;
    xwrite(fd, key, (int)s_strlen(key));
    xwrite(fd, eq, 1);
    xwrite(fd, value, (int)s_strlen(value));
    xwrite(fd, &nul, 1);
    xclose(fd);
    return 0;
}

int nvram_set(const char *key, const char *value)
{
    return shim_set(key, value);
}

int bcm_nvram_set(const char *key, const char *value)
{
    return shim_set(key, value);
}

int nvram_unset(const char *key)
{
    return shim_set(key, (const char *)0);
}

int bcm_nvram_unset(const char *key)
{
    return shim_set(key, (const char *)0);
}

int nvram_commit(void)
{
    return 0;
}

int bcm_nvram_commit(void)
{
    return 0;
}

int nvram_getall(char *buf, int len)
{
    int n, i;
    if (!buf || len <= 0)
        return -1;
    for (i = 0; i < len; i++)
        buf[i] = 0;
    n = load_file("/etc/nvram_defaults.txt", (u8 *)buf, len);
    if (n < 0)
        return -1;
    return 0;
}

int bcm_nvram_getall(char *buf, int len)
{
    return nvram_getall(buf, len);
}
