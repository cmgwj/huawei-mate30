/* appsu: perform a real Magisk su request as an app UID (default 10233) so the
 * daemon's per-UID policy decides.  Prints su's output and exit status. */
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    uid_t uid = argc > 1 ? (uid_t)strtoul(argv[1], NULL, 10) : 10233U;
    const char *target = argc > 2 ? argv[2] : "/system/bin/id";
    if (setgid(uid) || setgroups(0, NULL) || setuid(uid)) {
        printf("APP_DROP_FAIL errno=%d\n", errno);
        return 2;
    }
    printf("APP_UID=%d target=%s\n", getuid(), target);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        execl("/debug_ramdisk/su", "su", "-c", target, (char *)NULL);
        execl("/system/bin/sh", "sh", "-c", "true", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (WIFEXITED(st)) printf("APP_SU_EXIT=%d\n", WEXITSTATUS(st));
    else printf("APP_SU_SIGNAL=%d\n", WIFSIGNALED(st) ? WTERMSIG(st) : -1);
    return 0;
}
