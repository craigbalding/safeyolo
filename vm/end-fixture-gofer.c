#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/syscall.h>

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    int pid = atoi(argv[1]);
    if (pid <= 1) return 2;
    int fd = syscall(SYS_pidfd_open, pid, 0);
    if (fd < 0) { perror("pidfd_open"); return 1; }
    char path[80], stat[8192];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f || !fgets(stat, sizeof(stat), f)) return 1;
    fclose(f);
    char *end = strrchr(stat, ')');
    if (!end) return 1;
    char *field = strtok(end + 1, " ");
    for (int i = 3; i <= 22; i++, field = strtok(NULL, " ")) {
        if (!field || (i == 4 && strcmp(field, argv[2])) || (i == 22 && strcmp(field, argv[3]))) {
            fputs("fixture PID, parent or birth changed\n", stderr); return 1;
        }
    }
    if (syscall(SYS_pidfd_send_signal, fd, SIGKILL, NULL, 0)) { perror("end fixture gofer"); return 1; }
    puts("Stopped the verified fixture gofer using its pidfd.");
    return 0;
}
