/* Disposable ARM64 PID 1. Exercise the shipped guest helper before a panic. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void require(int ok, const char *message) {
    if (!ok) {
        dprintf(1, "VMCORE_PROBE_FAIL %s errno=%d %s\n", message, errno, strerror(errno));
        reboot(RB_POWER_OFF);
        for (;;) pause();
    }
}

static void show(const char *path) {
    int fd = open(path, O_RDONLY);
    require(fd >= 0, path);
    char bytes[4096];
    ssize_t count;
    while ((count = read(fd, bytes, sizeof(bytes))) > 0)
        require(write(1, bytes, count) == count, "observation write");
    require(count == 0, "observation read");
    close(fd);
}

static int helper(const char *action) {
    pid_t pid = fork();
    require(pid >= 0, "helper fork");
    if (pid == 0) {
        execl("/usr/bin/safeyolo-guest", "safeyolo-guest", "vmcore", action, NULL);
        dprintf(2, "VMCORE_HELPER_EXEC_FAIL %s: %s\n", action, strerror(errno));
        _exit(127);
    }
    int status;
    require(waitpid(pid, &status, 0) == pid && WIFEXITED(status), "helper wait");
    dprintf(1, "VMCORE_HELPER_EXIT %s %d\n", action, WEXITSTATUS(status));
    return WEXITSTATUS(status);
}

int main(void) {
    mkdir("/dev", 0755); mkdir("/proc", 0755); mkdir("/sys", 0755);
    require(mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) == 0, "devtmpfs");
    int console = open("/dev/console", O_RDWR);
    require(console >= 0, "console");
    require(dup2(console, 0) >= 0 && dup2(console, 1) >= 0 && dup2(console, 2) >= 0, "console descriptors");
    if (console > 2) close(console);
    setvbuf(stdout, NULL, _IONBF, 0);
    setenv("PATH", "/bin:/usr/bin:/sbin:/usr/sbin", 1);
    require(mount("proc", "/proc", "proc", 0, NULL) == 0, "proc");
    require(mount("sysfs", "/sys", "sysfs", 0, NULL) == 0, "sysfs");
    puts("VMCORE_PROBE_BEGIN");
    show("/proc/cmdline"); show("/proc/sys/kernel/random/boot_id");
    show("/sys/devices/system/cpu/online"); show("/proc/meminfo");
    int fd = open("/expected-exit", O_RDONLY);
    char expected;
    require(fd >= 0 && read(fd, &expected, 1) == 1, "expected helper result");
    close(fd);
    require(helper("prepare") == expected - '0', "preparation result");
    if (access("/stale-preparation", F_OK) == 0) {
        char run[128];
        int source = open("/probe-run", O_RDONLY);
        ssize_t count = source >= 0 ? read(source, run, sizeof(run) - 1) : -1;
        require(count > 0, "source run for stale-boot control");
        close(source);
        run[count] = '\0';
        FILE *record = fopen("/safeyolo-status/vmcore.json", "w");
        require(record != NULL, "stale preparation record");
        require(fprintf(record, "{\"generation\":\"%s\",\"boot_id\":\"00000000-0000-0000-0000-000000000000\",\"state\":\"ready\"}\n", run) > 0,
                "write stale boot identity");
        require(fclose(record) == 0, "close stale preparation");
        puts("VMCORE_PROBE_STALE_BOOT_INJECTED");
    }
    require(helper("status") == 0, "current readiness observation");
    puts("VMCORE_PROBE_PREPARATION_COMPLETE");
    if (access("/panic-after-prepare", F_OK) == 0) {
        puts("VMCORE_PROBE_CONTROLLED_PID1_EXIT");
        return 77;
    }
    puts("VMCORE_PROBE_NO_PANIC_COMPLETE");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
