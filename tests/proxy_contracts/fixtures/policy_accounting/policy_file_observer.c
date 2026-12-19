/* Test-only Linux file observations. LD_PRELOAD applies only to the fixture
 * proxy. No attachment, policy bytes, credential values or production changes.
 * Count successful opens and positive read syscalls separately. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* 1: a known policy descriptor; 2: only its supplied path matched. */
static _Atomic unsigned char selected[65536];
static int output = -1;
static dev_t device;
static ino_t inode;
static const char *source_path;

static int same_file(const struct stat *left, const struct stat *right) {
    return left->st_dev == right->st_dev && left->st_ino == right->st_ino;
}

static void record(const char *kind, long bytes, const char *identity, int flags,
                   int exact_path, const struct stat *opened, const struct stat *current) {
    if (output < 0) return;
    int saved = errno;
    struct timespec clock;
    clock_gettime(CLOCK_MONOTONIC, &clock);
    char current_identity[96];
    if (current) {
        snprintf(current_identity, sizeof(current_identity), "[%ju,%ju]",
                 (uintmax_t)current->st_dev, (uintmax_t)current->st_ino);
    } else {
        strcpy(current_identity, "null");
    }
    char row[512];
    int length = snprintf(row, sizeof(row),
        "%ld%09ld\t%ld\t%s\t{\"bytes\":%ld,\"identity\":\"%s\",\"flags\":%d,"
        "\"exact_path\":%s,\"opened\":[%ju,%ju],\"current\":%s,\"initial\":[%ju,%ju]}\n",
        clock.tv_sec, clock.tv_nsec, (long)getpid(), kind, bytes, identity, flags,
        exact_path ? "true" : "false", (uintmax_t)opened->st_dev, (uintmax_t)opened->st_ino,
        current_identity, (uintmax_t)device, (uintmax_t)inode);
    if (length < 0 || (size_t)length >= sizeof(row)) _exit(97);
    if (syscall(SYS_write, output, row, length) != length) _exit(97);
    errno = saved;
}

__attribute__((constructor)) static void start_observer(void) {
    const char *path = getenv("SAFEYOLO_POLICY_ACCOUNTING_SOURCE");
    const char *log = getenv("SAFEYOLO_POLICY_FILE_LOG");
    struct stat status;
    if (!path || !log) return;
    /* Keep the initial inode alive after replacement. Otherwise an unrelated
     * file can reuse that inode and be mistaken for the original policy. */
    int original = syscall(SYS_openat, AT_FDCWD, path, O_PATH | O_CLOEXEC, 0);
    if (original < 0) return;
    if (fstat(original, &status)) _exit(97);
    device = status.st_dev;
    inode = status.st_ino;
    source_path = path;
    output = syscall(SYS_openat, AT_FDCWD, log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (output < 0) _exit(97);
}

static int observed_open(int directory, const char *path, int flags, mode_t mode) {
    int fd = syscall(SYS_openat, directory, path, flags, mode);
    int saved = errno;
    struct stat status, current;
    if (fd >= 0 && fd < 65536 && output >= 0 && !fstat(fd, &status)) {
        int has_current = !stat(source_path, &current);
        int is_current = has_current && same_file(&status, &current);
        int is_initial = status.st_dev == device && status.st_ino == inode;
        int exact_path = !strcmp(path, source_path);
        selected[fd] = is_current || is_initial ? 1 : exact_path ? 2 : 0;
        if (selected[fd]) {
            record("open", 0, is_current ? "current" : is_initial ? "stale" : "unresolved",
                   flags, exact_path, &status, has_current ? &current : NULL);
        }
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

static void observed_io(const char *kind, int fd, ssize_t bytes) {
    int saved = errno;
    struct stat status, current;
    if (fd >= 0 && fd < 65536 && selected[fd] && bytes > 0 && !fstat(fd, &status)) {
        int has_current = !stat(source_path, &current);
        const char *identity = has_current && same_file(&status, &current) ? "current"
            : selected[fd] == 1 ? "stale" : "unresolved";
        record(kind, bytes, identity, -1, 0, &status, has_current ? &current : NULL);
    }
    errno = saved;
}

ssize_t read(int fd, void *buffer, size_t count) {
    ssize_t result = syscall(SYS_read, fd, buffer, count);
    observed_io("read", fd, result);
    return result;
}

ssize_t write(int fd, const void *buffer, size_t count) {
    ssize_t result = syscall(SYS_write, fd, buffer, count);
    observed_io("write", fd, result);
    return result;
}

int close(int fd) {
    if (fd >= 0 && fd < 65536) selected[fd] = 0;
    return syscall(SYS_close, fd);
}
