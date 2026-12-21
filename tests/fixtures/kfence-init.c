/* Disposable ARM64 kernel probe: no network, persistent disks or host mounts. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void require(int ok, const char *operation) {
    if (!ok) {
        printf("PROBE FAILED: %s: %s\n", operation, strerror(errno));
        fflush(stdout);
        reboot(RB_POWER_OFF);
        for (;;) pause();
    }
}

static void show(const char *path) {
    char buffer[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("unavailable\n"); return; }
    ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0)
        require(write(STDOUT_FILENO, buffer, count) == count, "console write");
    require(count == 0, "kernel read");
    close(fd);
}

static void measure(const char *phase) {
    unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
    unsigned long available = 0, slab = 0;
    FILE *file = fopen("/proc/stat", "r");
    require(file != NULL, "CPU statistics");
    require(fscanf(file, "cpu %llu %llu %llu %llu %llu %llu %llu %llu", &user,
                   &nice, &system, &idle, &iowait, &irq, &softirq, &steal) == 8,
            "CPU counters");
    fclose(file);
    file = fopen("/proc/meminfo", "r");
    require(file != NULL, "memory statistics");
    char line[256];
    while (fgets(line, sizeof(line), file)) {
        unsigned long value;
        if (sscanf(line, "MemAvailable: %lu kB", &value) == 1) available = value;
        if (sscanf(line, "Slab: %lu kB", &value) == 1) slab = value;
    }
    fclose(file);
    struct timespec now;
    require(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "monotonic clock");
    printf("MEASURE {\"phase\":\"%s\",\"elapsed_s\":%.6f,\"mem_available_kib\":%lu,"
           "\"slab_kib\":%lu,\"cpu_busy_ticks\":%llu,\"cpu_idle_ticks\":%llu,"
           "\"clock_ticks_per_s\":%ld}\n", phase, now.tv_sec + now.tv_nsec / 1e9,
           available, slab, user + nice + system + irq + softirq + steal,
           idle + iowait, sysconf(_SC_CLK_TCK));
    fflush(stdout);
}

int main(void) {
    mkdir("/dev", 0755);
    require(mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) == 0, "mount devtmpfs");
    int console = open("/dev/console", O_RDWR);
    require(console >= 0, "open console");
    require(dup2(console, STDIN_FILENO) >= 0 && dup2(console, STDOUT_FILENO) >= 0 &&
            dup2(console, STDERR_FILENO) >= 0, "connect console");
    if (console > STDERR_FILENO) close(console);
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/scratch", 0755);
    require(mount("proc", "/proc", "proc", 0, NULL) == 0, "mount proc");
    require(mount("sysfs", "/sys", "sysfs", 0, NULL) == 0, "mount sysfs");
    require(mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL) == 0, "mount debugfs");
    require(mount("tmpfs", "/scratch", "tmpfs", 0, "size=8m") == 0, "mount scratch");
    printf("KFENCE_PROBE_BEGIN\n");
    show("/proc/sys/kernel/osrelease");
    show("/proc/sys/kernel/random/boot_id");
    show("/sys/module/kfence/parameters/sample_interval");
    show("/sys/kernel/debug/kfence/stats");
    printf("KFENCE_PROBE_END\n");
    measure("before_idle");
    struct timespec remaining = {10, 0};
    while (nanosleep(&remaining, &remaining) != 0) require(errno == EINTR, "idle interval");
    measure("after_idle");
    char data[1024]; memset(data, 'x', sizeof(data));
    for (int i = 0; i < 5000; i++) {
        char path[80]; snprintf(path, sizeof(path), "/scratch/file-%d", i);
        int fd = open(path, O_CREAT | O_RDWR, 0600);
        require(fd >= 0, "workload open");
        require(write(fd, data, sizeof(data)) == sizeof(data), "workload write");
        require(lseek(fd, 0, SEEK_SET) == 0, "workload seek");
        require(read(fd, data, sizeof(data)) == sizeof(data), "workload read");
        require(close(fd) == 0, "workload close");
        require(unlink(path) == 0, "workload unlink");
    }
    measure("after_workload");
    printf("KFENCE_WORKLOAD_COMPLETE files=5000 bytes_per_file=1024\n");
    show("/sys/kernel/debug/kfence/stats");
    printf("KFENCE_PROBE_COMPLETE\n");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
