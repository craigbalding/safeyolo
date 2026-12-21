/* Linux regression fixture. Change only the selected process's path attributes.
 * Descriptor attributes and the underlying files remain unchanged. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int selected(const char *path) {
    const char *target = getenv("SAFEYOLO_TEST_PATH_METADATA");
    return target && path && strcmp(path, target) == 0;
}

static uid_t stale_uid(void) {
    return geteuid() == 0 ? 1 : 0;
}

int statx(int directory, const char *path, int flags, unsigned int mask,
          struct statx *metadata) {
    int (*next)(int, const char *, int, unsigned int, struct statx *) =
        dlsym(RTLD_NEXT, "statx");
    if (!next) {
        errno = ENOSYS;
        return -1;
    }
    int result = next(directory, path, flags, mask, metadata);
    if (result == 0 && selected(path)) {
        metadata->stx_uid = stale_uid();
        metadata->stx_gid = stale_uid();
        if (getenv("SAFEYOLO_TEST_PATH_INODE_MISMATCH"))
            metadata->stx_ino ^= 1;
    }
    return result;
}

#define PATH_METADATA(function, parameters, arguments)                          \
    int function parameters {                                                  \
        int (*next) parameters = dlsym(RTLD_NEXT, #function);                   \
        if (!next) {                                                           \
            errno = ENOSYS;                                                    \
            return -1;                                                         \
        }                                                                      \
        int result = next arguments;                                           \
        if (result == 0 && selected(path)) {                                    \
            metadata->st_uid = stale_uid();                                    \
            metadata->st_gid = stale_uid();                                    \
            if (getenv("SAFEYOLO_TEST_PATH_INODE_MISMATCH"))                     \
                metadata->st_ino ^= 1;                                         \
        }                                                                      \
        return result;                                                         \
    }

PATH_METADATA(lstat,
              (const char *path, struct stat *metadata), (path, metadata))
PATH_METADATA(lstat64,
              (const char *path, struct stat64 *metadata), (path, metadata))
PATH_METADATA(fstatat,
              (int directory, const char *path, struct stat *metadata, int flags),
              (directory, path, metadata, flags))
PATH_METADATA(fstatat64,
              (int directory, const char *path, struct stat64 *metadata, int flags),
              (directory, path, metadata, flags))
