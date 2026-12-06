#define _GNU_SOURCE
#include "krw_broker.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>

static int parse_u64(const char *text, uint64_t *value) {
    if (!text || !value) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 0);
    if (errno || !end || *end) return -1;
    *value = (uint64_t)parsed;
    return 0;
}
static int nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}
static int parse_cookie(const char *text, uint64_t cookie[2]) {
    if (!text || strlen(text) != 32U) return -1;
    for (unsigned half = 0; half < 2U; half++) {
        uint64_t value = 0;
        for (unsigned i = 0; i < 16U; i++) {
            int digit = nibble(text[half * 16U + i]);
            if (digit < 0) return -1;
            value = (value << 4) | (unsigned)digit;
        }
        cookie[half] = value;
    }
    return 0;
}
static int parse_hex(const char *text, unsigned char *value, size_t capacity,
                     size_t *length) {
    if (!text || !value || !length) return -1;
    size_t chars = strlen(text);
    if (!chars || (chars & 1U) || chars / 2U > capacity) return -1;
    for (size_t i = 0; i < chars / 2U; i++) {
        int hi = nibble(text[i * 2U]), lo = nibble(text[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return -1;
        value[i] = (unsigned char)((hi << 4) | lo);
    }
    *length = chars / 2U;
    return 0;
}
static int exchange(int fd, const struct tas305_krw_request *request,
                    struct tas305_krw_response *response) {
    ssize_t sent;
    do sent = send(fd, request, sizeof(*request), MSG_NOSIGNAL);
    while (sent < 0 && errno == EINTR);
    if (sent != (ssize_t)sizeof(*request)) return -1;
    struct iovec iov = {.iov_base = response, .iov_len = sizeof(*response)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t got;
    do got = recvmsg(fd, &msg, 0); while (got < 0 && errno == EINTR);
    return got == (ssize_t)sizeof(*response) && !(msg.msg_flags & MSG_TRUNC)
               ? 0 : -1;
}
static int run_command(int fd, const uint64_t cookie[2], uint64_t sequence,
                       int argc, char **argv) {
    if (argc < 1) return -1;
    struct tas305_krw_request request;
    memset(&request, 0, sizeof(request));
    request.magic = TAS305_KRW_MAGIC;
    request.version = TAS305_KRW_VERSION;
    request.sequence = sequence;
    request.cookie[0] = cookie[0]; request.cookie[1] = cookie[1];
    if (!strcmp(argv[0], "ping") && argc == 1) request.op = TAS305_KRW_PING;
    else if (!strcmp(argv[0], "read") && argc == 3) {
        uint64_t length = 0; request.op = TAS305_KRW_READ;
        if (parse_u64(argv[1], &request.address) ||
            parse_u64(argv[2], &length) || !length ||
            length > TAS305_KRW_READ_MAX) return -1;
        request.length = (uint32_t)length;
    } else if (!strcmp(argv[0], "write-cmp") && argc == 4) {
        size_t old_length = 0, new_length = 0;
        request.op = TAS305_KRW_WRITE_CMP;
        if (parse_u64(argv[1], &request.address) ||
            parse_hex(argv[2], request.compare, sizeof(request.compare),
                      &old_length) ||
            parse_hex(argv[3], request.value, sizeof(request.value),
                      &new_length) || old_length != new_length) return -1;
        request.length = (uint32_t)old_length;
    } else if (!strcmp(argv[0], "shutdown") && argc == 1)
        request.op = TAS305_KRW_SHUTDOWN;
    else return -1;
    struct tas305_krw_response response;
    memset(&response, 0, sizeof(response));
    if (exchange(fd, &request, &response) ||
        response.magic != TAS305_KRW_MAGIC ||
        response.version != TAS305_KRW_VERSION ||
        response.op != request.op || response.sequence != request.sequence)
        return -2;
    if (response.status) {
        fprintf(stderr, "error status=%d stage=%u\n", response.status,
                response.stage);
        return -1;
    }
    if (request.op == TAS305_KRW_READ) {
        if (response.length != request.length) return -2;
        for (uint32_t i = 0; i < response.length; i++)
            printf("%02x", response.value[i]);
        putchar('\n');
    } else printf("ok stage=%u\n", response.stage);
    return 0;
}
int main(int argc, char **argv) {
    const char *name = getenv("GHOSTLOCK_KRW_SOCKET");
    const char *cookie_text = getenv("GHOSTLOCK_KRW_COOKIE");
    uint64_t cookie[2] = {0}, sequence = 0;
    size_t name_length = name ? strlen(name) : 0;
    if (!name_length || name_length >= 63U ||
        parse_cookie(cookie_text, cookie) || argc < 2 ||
        getrandom(&sequence, sizeof(sequence), 0) !=
            (ssize_t)sizeof(sequence) || !sequence) return 2;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return 2;
    /* A compare-write can require read, commit and fail-closed rollback
     * workers.  Keep the client bound finite but longer than one worker
     * deadline. */
    const struct timeval timeout = {.tv_sec = 15, .tv_usec = 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                   sizeof(timeout))) {
        close(fd); return 2;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address)); address.sun_family = AF_UNIX;
    memcpy(address.sun_path + 1, name, name_length);
    socklen_t length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                   1U + name_length);
    if (connect(fd, (const struct sockaddr *)&address, length)) {
        close(fd); return 2;
    }
    int result = run_command(fd, cookie, sequence, argc - 1, argv + 1);
    int close_result = close(fd);
    return result || close_result ? 1 : 0;
}
