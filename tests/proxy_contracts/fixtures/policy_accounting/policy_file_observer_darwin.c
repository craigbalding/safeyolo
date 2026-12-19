/* Test-only Darwin file observations in owned fixture children.
 * No policy bytes are recorded. mmap, pread and direct syscalls are not observed. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The installed SDK omits dyld-interposing.h. Supply only dyld's two-pointer
 * __interpose record ABI; no external header or package is needed. */
#define INTERPOSE(function) \
    __attribute__((used, section("__DATA,__interpose"))) \
    static const struct { const void *replacement; const void *original; } \
    binding_##function = {(const void *)&observe_##function, (const void *)&function};

static _Atomic unsigned char selected[65536];
static int output = -1;
static dev_t device;
static ino_t inode;
static const char *source_path;

static void record(const char *kind, ssize_t bytes) {
    int saved = errno;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    char row[128];
    int length = snprintf(row, sizeof(row), "%ld%09ld\t%ld\t%s\t%zd\n",
                          now.tv_sec, now.tv_nsec, (long)getpid(), kind, bytes);
    if (write(output, row, (size_t)length) != length) _exit(97);
    errno = saved;
}

__attribute__((constructor)) static void start_observer(void) {
    source_path = getenv("SAFEYOLO_POLICY_ACCOUNTING_SOURCE");
    const char *log = getenv("SAFEYOLO_POLICY_FILE_LOG");
    struct stat status;
    if (!source_path || !log || stat(source_path, &status)) return;
    device = status.st_dev;
    inode = status.st_ino;
    output = open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (output < 0) _exit(97);
}

static int observed_open(int directory, const char *path, int flags, mode_t mode) {
    int fd = openat(directory, path, flags, mode);
    int saved = errno;
    struct stat status;
    if (fd >= 0 && fd < 65536 && output >= 0 && !fstat(fd, &status)) {
        selected[fd] = !strcmp(path, source_path)
            || (status.st_dev == device && status.st_ino == inode);
        if (selected[fd]) record("open", 0);
    }
    errno = saved;
    return fd;
}

static int observe_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); mode = va_arg(args, int); va_end(args);
    }
    return observed_open(AT_FDCWD, path, flags, mode);
}
INTERPOSE(open)

static int observe_openat(int directory, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); mode = va_arg(args, int); va_end(args);
    }
    return observed_open(directory, path, flags, mode);
}
INTERPOSE(openat)

static ssize_t observe_read(int fd, void *buffer, size_t count) {
    ssize_t result = read(fd, buffer, count);
    if (fd >= 0 && fd < 65536 && selected[fd] && result > 0) record("read", result);
    return result;
}
INTERPOSE(read)

static ssize_t observe_write(int fd, const void *buffer, size_t count) {
    ssize_t result = write(fd, buffer, count);
    if (fd >= 0 && fd < 65536 && selected[fd] && result > 0) record("write", result);
    return result;
}
INTERPOSE(write)

static int observe_close(int fd) {
    if (fd >= 0 && fd < 65536) selected[fd] = 0;
    return close(fd);
}
INTERPOSE(close)
