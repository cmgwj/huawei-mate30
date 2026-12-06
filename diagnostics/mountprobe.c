#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
int main(int argc, char **argv) {
    const char *src = argc > 1 ? argv[1] : "none";
    const char *dst = argc > 2 ? argv[2] : "/data/local/tmp/lt";
    const char *type = argc > 3 ? argv[3] : "tmpfs";
    const char *opts = argc > 4 && strcmp(argv[4], "-") ? argv[4] : NULL;
    int rc = mount(src, dst, type, 0, opts);
    printf("MOUNTPROBE dst=%s opts=%s rc=%d errno=%d (%s)\n", dst, opts ? opts : "(null)", rc, errno, strerror(errno));
    return rc ? 1 : 0;
}
