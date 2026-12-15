#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static void finish(int signal_number) {
    (void)signal_number;
    _exit(7);
}

int main(void) {
    int marker = open("/state/has-run", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (marker >= 0) {
        close(marker);
        sleep(12);
        return 6;
    }
    signal(SIGUSR1, finish);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(18883),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) ||
        listen(listener, 1)) return 8;
    for (;;) pause();
}
