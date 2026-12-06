#define _GNU_SOURCE
#include "ashmem_seed.h"

#include "target.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define ASHMEM_SET_NAME \
    _IOW(TAS305_ASHMEM_IOC_TYPE, 1, char[ASHMEM_NAME_LEN])

static int try_open_path(const char *path, char path_out[256]) {
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd >= 0 && path_out) snprintf(path_out, 256, "%s", path);
    return fd;
}

int open_target_ashmem(char path_out[256]) {
    /* Huawei user builds commonly expose a boot-suffixed alias.  Try aliases
     * before the standard node because shell policy may deny /dev/ashmem. */
    DIR *dir = opendir("/dev");
    if (dir) {
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            if (strncmp(entry->d_name, "ashmem", 6) != 0 ||
                strcmp(entry->d_name, "ashmem") == 0)
                continue;
            char path[256];
            int length = snprintf(path, sizeof(path), "/dev/%s",
                                  entry->d_name);
            if (length <= 0 || (size_t)length >= sizeof(path)) continue;
            int fd = try_open_path(path, path_out);
            if (fd >= 0) {
                (void)closedir(dir);
                return fd;
            }
        }
        (void)closedir(dir);
    }
    return try_open_path("/dev/ashmem", path_out);
}

static void put32(unsigned char *bytes, size_t offset, uint32_t value) {
    memcpy(bytes + offset, &value, sizeof(value));
}

static void put64(unsigned char *bytes, size_t offset, uint64_t value) {
    memcpy(bytes + offset, &value, sizeof(value));
}

static int set_nonzero_image(int fd, const unsigned char *blob,
                             size_t length) {
    char name[ASHMEM_NAME_LEN];
    if (!blob || !length || length >= sizeof(name)) return -1;
    memset(name, 'S', sizeof(name));
    for (size_t i = 0; i < length; i++)
        name[i] = blob[i] ? (char)blob[i] : 1;
    name[length] = 0;
    return ioctl(fd, ASHMEM_SET_NAME, name);
}

static int set_zero_at(int fd, const unsigned char *blob, size_t position) {
    char name[ASHMEM_NAME_LEN];
    if (!blob || position >= sizeof(name)) return -1;
    memset(name, 'S', sizeof(name));
    for (size_t i = 0; i < position; i++)
        name[i] = blob[i] ? (char)blob[i] : 1;
    name[position] = 0;
    return ioctl(fd, ASHMEM_SET_NAME, name);
}

static int set_binary_name(int fd, const unsigned char *blob, size_t length) {
    if (set_nonzero_image(fd, blob, length)) return -1;
    for (size_t i = length; i > 0; i--)
        if (!blob[i - 1] && set_zero_at(fd, blob, i - 1)) return -1;
    return 0;
}

int install_fake_security(int fd, uint64_t area, uint32_t sid,
                          uint64_t stale_waiter,
                          uint64_t *fake_security_out) {
    if (fd < 0 || !sid || sid >= 65536U ||
        !tas305_kernel_ptr(area) || !tas305_kernel_ptr(stale_waiter) ||
        !fake_security_out)
        return -1;
    const uint64_t fake = area + FAKE_FOPS_AREA_OFF;
    if (!tas305_kernel_ptr(fake) || (fake & 7U)) return -1;

    enum { SECURITY_BYTES = 24U };
    unsigned char blob[FAKE_FOPS_BLOB_OFF + SECURITY_BYTES];
    memset(blob, 0, sizeof(blob));
    for (size_t i = 0; i < FAKE_FOPS_BLOB_OFF; i++)
        blob[i] = (unsigned char)('G' + i);
    const size_t sec = FAKE_FOPS_BLOB_OFF;
    put32(blob, sec + 0, sid);       /* osid */
    put32(blob, sec + 4, sid);       /* sid */
    put32(blob, sec + 8, 0);         /* exec_sid */
    put32(blob, sec + 12, 0);        /* create_sid */
    put64(blob, sec + 16, stale_waiter);
    if (set_binary_name(fd, blob, sizeof(blob))) return -1;
    *fake_security_out = fake;
    printf("FAKE_SECURITY area=0x%016llx address=0x%016llx sid=%u "
           "branch_cookie=0x%016llx\n",
           (unsigned long long)area, (unsigned long long)fake, sid,
           (unsigned long long)stale_waiter);
    return 0;
}
