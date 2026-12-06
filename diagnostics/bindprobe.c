/* bindprobe: try an AF_UNIX pathname bind exactly like magiskd does and report
 * the outcome, so the SELinux/DAC decision can be observed without the daemon.
 * usage: bindprobe <path> [mode]
 *   mode 0 (default): bind and leave the socket node in place
 *   mode 1: unlink the node again after a successful bind
 * exit: 0 bound, 1 bind failed, 2 usage/setup failure
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <path> [unlink_after]\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    int unlink_after = argc > 2 ? atoi(argv[2]) : 0;
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return 2;
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        printf("BINDPROBE socket_fail errno=%d (%s)\n", errno, strerror(errno));
        return 2;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1U);
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address))) {
        printf("BINDPROBE bind_fail errno=%d (%s)\n", errno, strerror(errno));
        close(fd);
        return 1;
    }
    struct stat st;
    printf("BINDPROBE bind_ok mode=%04o\n",
           stat(path, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0U);
    close(fd);
    if (unlink_after) unlink(path);
    return 0;
}
