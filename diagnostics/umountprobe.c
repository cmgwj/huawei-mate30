#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
int main(int argc, char **argv) {
    const char *p = argc > 1 ? argv[1] : "/debug_ramdisk";
    for (int i = 0; i < 6; ++i) {
        errno = 0;
        int rc = umount2(p, 0);
        printf("UMOUNT2 try=%d rc=%d errno=%d (%s)\n", i, rc, rc ? errno : 0,
               rc ? strerror(errno) : "ok");
        if (rc) break;
    }
    return 0;
}
