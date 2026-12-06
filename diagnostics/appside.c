/* appside: drop to the Magisk Manager uid and probe exactly what the app must
 * do to reach the daemon: traverse /debug_ramdisk, find .magisk/device and
 * connect to the control socket.  Prints each step's outcome. */
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void step(const char *what, int rc, int err) {
    printf("%-42s rc=%d errno=%d (%s)\n", what, rc, rc ? err : 0, rc ? strerror(err) : "ok");
}

int main(void) {
    if (setgid(10232) || setgroups(0, NULL) || setuid(10232)) {
        printf("DROP_FAIL errno=%d\n", errno);
        return 2;
    }
    printf("uid=%d gid=%d\n", getuid(), getgid());
    struct stat st;
    step("stat /debug_ramdisk", stat("/debug_ramdisk", &st), errno);
    step("stat /debug_ramdisk/.magisk", stat("/debug_ramdisk/.magisk", &st), errno);
    step("stat .magisk/device", stat("/debug_ramdisk/.magisk/device", &st), errno);
    step("stat .magisk/device/socket", stat("/debug_ramdisk/.magisk/device/socket", &st), errno);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { printf("socket_fail errno=%d\n", errno); return 1; }
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, "/debug_ramdisk/.magisk/device/socket", sizeof(a.sun_path) - 1);
    int rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
    printf("%-42s rc=%d errno=%d (%s)\n", "connect socket", rc, rc ? errno : 0,
           rc ? strerror(errno) : "ok");
    if (!rc) {
        /* Magisk protocol: u32 code, u32 argc (no padding needed for AF_UNIX creds) */
        unsigned int hello[2] = {0 /*PING*/, 0};
        if (write(fd, hello, sizeof(hello)) == (ssize_t)sizeof(hello))
            printf("ping_sent ok\n");
        unsigned int reply[8] = {0};
        ssize_t n = read(fd, reply, sizeof(reply));
        printf("ping_reply n=%zd first=%u\n", n, n > 0 ? reply[0] : 0U);
    }
    close(fd);
    return 0;
}
