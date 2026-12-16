/* Test-only Linux file observations. LD_PRELOAD applies only to the fixture
 * proxy. No attachment, policy bytes, credential values or production changes.
 * Count successful opens and positive read syscalls separately. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Atomic unsigned char selected[65536];
static int output = -1;
static dev_t device;
static ino_t inode;
static const char *source_path;

static void record(const char *kind, long bytes) {
    if (output < 0) return;
    int saved = errno;
    struct timespec clock;
    clock_gettime(CLOCK_MONOTONIC, &clock);
    char row[128];
    int length = snprintf(row, sizeof(row), "%ld%09ld\t%ld\t%s\t%ld\n",
                          clock.tv_sec, clock.tv_nsec, (long)getpid(), kind, bytes);
    if (syscall(SYS_write, output, row, length) != length) _exit(97);
    errno = saved;
}

__attribute__((constructor)) static void start_observer(void) {
    const char *path = getenv("SAFEYOLO_POLICY_ACCOUNTING_SOURCE");
    const char *log = getenv("SAFEYOLO_POLICY_FILE_LOG");
    struct stat status;
    if (!path || !log || stat(path, &status)) return;
    device = status.st_dev;
    inode = status.st_ino;
    source_path = path;
    output = syscall(SYS_openat, AT_FDCWD, log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (output < 0) _exit(97);
}

static int observed_open(int directory, const char *path, int flags, mode_t mode) {
    int fd = syscall(SYS_openat, directory, path, flags, mode);
    int saved = errno;
    struct stat status;
    if (fd >= 0 && fd < 65536 && output >= 0 && !fstat(fd, &status)
        && (!strcmp(path, source_path) || (status.st_dev == device && status.st_ino == inode))) {
        selected[fd] = 1;
        record("open", 0);
    }
    errno = saved;
    return fd;
}

#define OPEN(name) \
int name(const char *path, int flags, ...) { \
    mode_t mode = 0; \
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) { \
        va_list args; va_start(args, flags); mode = va_arg(args, int); va_end(args); \
    } \
    return observed_open(AT_FDCWD, path, flags, mode); \
}
OPEN(open)
OPEN(open64)

#define OPENAT(name) \
int name(int directory, const char *path, int flags, ...) { \
    mode_t mode = 0; \
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) { \
        va_list args; va_start(args, flags); mode = va_arg(args, int); va_end(args); \
    } \
    return observed_open(directory, path, flags, mode); \
}
OPENAT(openat)
OPENAT(openat64)

ssize_t read(int fd, void *buffer, size_t count) {
    ssize_t result = syscall(SYS_read, fd, buffer, count);
    if (fd >= 0 && fd < 65536 && selected[fd] && result > 0) record("read", result);
    return result;
}

ssize_t write(int fd, const void *buffer, size_t count) {
    ssize_t result = syscall(SYS_write, fd, buffer, count);
    if (fd >= 0 && fd < 65536 && selected[fd] && result > 0) record("write", result);
    return result;
}

int close(int fd) {
    if (fd >= 0 && fd < 65536) selected[fd] = 0;
    return syscall(SYS_close, fd);
}
