#define _GNU_SOURCE
#include "krw_broker.h"

#include "kbase_page_access.h"
#include "target.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/ioctl.h>
#include <stddef.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ASHMEM_GET_SIZE_LOCAL _IO(TAS305_ASHMEM_IOC_TYPE, 4)
#define ROOT_REFRESH_SHARED_BYTES 4096U
#define ROOT_REFRESH_WAIT_MS 30000U
#define BROKER_WORKER_TIMEOUT_MS 5000U
#define BROKER_CLIENT_TIMEOUT_SEC 15
#define BROKER_WORKER_MAGIC 0x57524b33U
#define BROKER_WORKER_WRITE_STARTED (1U << 0)
#define BROKER_WORKER_WRITE_VERIFIED (1U << 1)

enum broker_worker_kind {
    BROKER_WORKER_READ = 1,
    BROKER_WORKER_COMMIT = 2,
    BROKER_WORKER_ROLLBACK = 3
};

enum root_refresh_shared_state {
    ROOT_REFRESH_IDLE = 0,
    ROOT_REFRESH_READY = 1,
    ROOT_REFRESH_RUN = 2,
    ROOT_REFRESH_WORKING = 3,
    ROOT_REFRESH_DONE_OK = 4,
    ROOT_REFRESH_FAILED = 5,
    ROOT_REFRESH_CANCEL = 6
};

struct root_refresh_shared {
    _Atomic uint32_t state;
    struct tas305_krw_root_refresh_job job;
    struct tas305_krw_root_refresh_result result;
};

struct refresh_cred_view {
    uint32_t ids[8];
    uint32_t securebits;
    uint64_t inheritable, permitted, effective, bounding, ambient;
    uint64_t security;
};

struct refresh_tasksec_view {
    uint32_t osid, sid, exec_sid, create_sid, keycreate_sid, sockcreate_sid;
};

_Static_assert(sizeof(struct tas305_krw_identity_report) <=
                   TAS305_KRW_READ_MAX,
               "identity report exceeds response payload");
_Static_assert(sizeof(struct root_refresh_shared) <= ROOT_REFRESH_SHARED_BYTES,
               "root refresh shared record exceeds one page");

struct broker_runtime {
    int socket_fd;
    int listener_fd;
    int ashmem_fd;
    uint64_t area, file, text_base;
    uint64_t linear_text_alias;
    uint64_t cookie[2];
    uint64_t expected_sequence;
    char socket_name[64];
    int stage;
    struct kbase_mmap_plan recovery_plan;
    struct kbase_page_access access;
    struct root_refresh_shared *refresh_shared;
};

struct broker_client_range {
    uint64_t logical;
    uint64_t effective;
    size_t length;
    int logical_class;
};

struct broker_worker_result {
    uint32_t magic;
    uint16_t kind;
    uint16_t reserved;
    int32_t status;
    uint32_t flags;
    uint32_t length;
    uint32_t reserved2;
    unsigned char value[TAS305_KRW_READ_MAX];
};

static _Noreturn void broker_park(void) {
    const struct timespec pause = {.tv_sec = 3600, .tv_nsec = 0};
    for (;;) (void)nanosleep(&pause, NULL);
}

static int exact_recv(int fd, void *value, size_t length) {
    struct iovec iov = {.iov_base = value, .iov_len = length};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t got;
    do got = recvmsg(fd, &msg, 0); while (got < 0 && errno == EINTR);
    if (got == 0) return 1;
    return got == (ssize_t)length && !(msg.msg_flags & MSG_TRUNC) ? 0 : -1;
}

static int exact_send(int fd, const void *value, size_t length) {
    ssize_t sent;
    do sent = send(fd, value, length, MSG_NOSIGNAL);
    while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)length ? 0 : -1;
}

static int overlaps(uint64_t address, size_t length, uint64_t start,
                    size_t protected_length) {
    if (!length || !protected_length ||
        address > UINT64_MAX - (length - 1U) ||
        start > UINT64_MAX - (protected_length - 1U))
        return 1;
    uint64_t last = address + length - 1U;
    uint64_t protected_last = start + protected_length - 1U;
    return address <= protected_last && last >= start;
}

static int protected_write(const struct broker_runtime *runtime,
                           uint64_t address, size_t length) {
    uint64_t file_page = runtime->file & ~(uint64_t)0xfffU;
    uint64_t area_page = runtime->area & ~(uint64_t)0xfffU;
    size_t area_pages =
        (size_t)(((runtime->area & 0xfffU) + 0xf0U + 0xfffU) &
                 ~(uint64_t)0xfffU);
    return overlaps(address, length, file_page, 4096U) ||
           overlaps(address, length, area_page, area_pages) ||
           !runtime->linear_text_alias ||
           overlaps(address, length, runtime->linear_text_alias,
                    TAS305_KIMAGE_DATA_OFF);
}

static int broker_normalize_client_range(
    const struct broker_runtime *runtime, uint64_t address, size_t length,
    int write_access, struct broker_client_range *range) {
    if (!runtime || !range || !length ||
        address > UINT64_MAX - (length - 1U)) {
        errno = EINVAL;
        return -1;
    }
    int logical_class = kbase_mmap_bridge_address_supported(
        runtime->text_base, address, length, write_access);
    if (logical_class != KBASE_MMAP_ADDRESS_LINEAR &&
        logical_class != KBASE_MMAP_ADDRESS_KIMAGE) {
        errno = EINVAL;
        return -1;
    }
    uint64_t effective = address;
    if (logical_class == KBASE_MMAP_ADDRESS_KIMAGE) {
        if (!runtime->linear_text_alias || address < runtime->text_base) {
            errno = EINVAL;
            return -1;
        }
        uint64_t delta = address - runtime->text_base;
        if (delta > UINT64_MAX - runtime->linear_text_alias) {
            errno = ERANGE;
            return -1;
        }
        effective = runtime->linear_text_alias + delta;
    }
    if (effective > UINT64_MAX - (length - 1U) ||
        kbase_mmap_bridge_address_supported(runtime->text_base, effective,
                                             length, write_access) !=
            KBASE_MMAP_ADDRESS_LINEAR) {
        errno = ERANGE;
        return -1;
    }
    if (write_access &&
        (protected_write(runtime, address, length) ||
         protected_write(runtime, effective, length))) {
        errno = EPERM;
        return -1;
    }
    range->logical = address;
    range->effective = effective;
    range->length = length;
    range->logical_class = logical_class;
    return 0;
}

static uint32_t refresh_load32(const unsigned char *bytes, size_t offset) {
    uint32_t value = 0;
    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

static uint64_t refresh_load64(const unsigned char *bytes, size_t offset) {
    uint64_t value = 0;
    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

static int refresh_direct_object(uint64_t address, size_t length) {
    if (!length || address < TAS305_LINEAR_START ||
        address > UINT64_MAX - (length - 1U))
        return 0;
    uint64_t last = address + length - 1U;
    return address - TAS305_LINEAR_START <
               TAS305_LINEAR_END - TAS305_LINEAR_START &&
           last - TAS305_LINEAR_START <
               TAS305_LINEAR_END - TAS305_LINEAR_START;
}

static int refresh_read(struct broker_runtime *runtime, uint64_t address,
                        void *value, size_t length) {
    return kbase_page_access_read(&runtime->access, address, value, length) ==
                   (ssize_t)length
               ? 0 : -1;
}

static int refresh_write(struct broker_runtime *runtime, uint64_t address,
                         const void *value, size_t length) {
    return kbase_page_access_write(&runtime->access, address, value, length) ==
                   (ssize_t)length
               ? 0 : -1;
}

static int refresh_read_cred(struct broker_runtime *runtime, uint64_t address,
                             struct refresh_cred_view *view) {
    unsigned char bytes[CRED_SIZE];
    if (!view || !refresh_direct_object(address, sizeof(bytes)) ||
        refresh_read(runtime, address, bytes, sizeof(bytes)))
        return -1;
    for (unsigned i = 0; i < 8U; i++)
        view->ids[i] = refresh_load32(bytes, CRED_UID_OFF + i * 4U);
    view->securebits = refresh_load32(bytes, CRED_SECUREBITS_OFF);
    view->inheritable = refresh_load64(bytes, CRED_CAP_INHERITABLE_OFF);
    view->permitted = refresh_load64(bytes, CRED_CAP_PERMITTED_OFF);
    view->effective = refresh_load64(bytes, CRED_CAP_EFFECTIVE_OFF);
    view->bounding = refresh_load64(bytes, CRED_CAP_BSET_OFF);
    view->ambient = refresh_load64(bytes, CRED_CAP_AMBIENT_OFF);
    view->security = refresh_load64(bytes, CRED_SECURITY_OFF);
    return 0;
}

static int refresh_read_tasksec(struct broker_runtime *runtime,
                                uint64_t address,
                                struct refresh_tasksec_view *view) {
    unsigned char bytes[SELINUX_TASKSEC_SIZE];
    if (!view || !refresh_direct_object(address, sizeof(bytes)) ||
        refresh_read(runtime, address, bytes, sizeof(bytes)))
        return -1;
    view->osid = refresh_load32(bytes, SELINUX_OSID_OFF);
    view->sid = refresh_load32(bytes, SELINUX_SID_OFF);
    view->exec_sid = refresh_load32(bytes, 0x08U);
    view->create_sid = refresh_load32(bytes, 0x0cU);
    view->keycreate_sid = refresh_load32(bytes, 0x10U);
    view->sockcreate_sid = refresh_load32(bytes, 0x14U);
    return 0;
}

static int refresh_ids_are(const struct refresh_cred_view *view,
                           uint32_t value) {
    if (!view) return 0;
    for (unsigned i = 0; i < 8U; i++)
        if (view->ids[i] != value) return 0;
    return 1;
}

static int refresh_tasksec_is(const struct refresh_tasksec_view *view,
                              uint32_t osid, uint32_t sid) {
    return view && view->osid == osid && view->sid == sid &&
           !view->exec_sid && !view->create_sid && !view->keycreate_sid &&
           !view->sockcreate_sid;
}

static int refresh_job_valid(const struct broker_runtime *runtime,
                             const struct tas305_krw_root_refresh_job *job) {
    const uint64_t full_caps = (1ULL << (TAS305_CAP_LAST + 1U)) - 1ULL;
    return runtime && job && job->pid && !job->reserved &&
           !(job->task & 7U) && !(job->old_cred & 7U) &&
           !(job->old_security & 7U) && !(job->old_tasksec & 3U) &&
           !(job->setgid_cred & 7U) && !(job->final_cred & 7U) &&
           refresh_direct_object(job->task,
                                 TASK_CRED_OFF + sizeof(uint64_t)) &&
           refresh_direct_object(job->old_cred, CRED_SIZE) &&
           refresh_direct_object(job->old_security,
                                 job->tasksec_delta + SELINUX_TASKSEC_SIZE) &&
           refresh_direct_object(job->old_tasksec, SELINUX_TASKSEC_SIZE) &&
           refresh_direct_object(job->setgid_cred, CRED_SIZE) &&
           refresh_direct_object(job->final_cred, CRED_SIZE) &&
           job->old_cred != job->setgid_cred &&
           job->old_cred != job->final_cred &&
           job->setgid_cred != job->final_cred &&
           job->old_security != job->old_cred &&
           job->old_tasksec != job->old_cred &&
           job->tasksec_delta <= 0x100U && !(job->tasksec_delta & 3U) &&
           job->old_security <= UINT64_MAX - job->tasksec_delta &&
           job->old_security + job->tasksec_delta == job->old_tasksec &&
           job->shell_sid && job->target_sid &&
           job->shell_sid != job->target_sid && job->cap_mask == full_caps;
}

static uint32_t refresh_observe(
    struct broker_runtime *runtime,
    const struct tas305_krw_root_refresh_job *job, int final_state,
    struct tas305_krw_root_refresh_result *result) {
    memset(result, 0, sizeof(*result));
    if (!refresh_job_valid(runtime, job))
        return TAS305_KRW_REFRESH_FAIL_JOB;
    result->gate_bits |= TAS305_KRW_REFRESH_GATE_JOB;

    uint32_t pid = 0;
    uint64_t real_cred = 0, cred = 0;
    if (refresh_read(runtime, job->task + TASK_PID_OFF, &pid, sizeof(pid)) ||
        refresh_read(runtime, job->task + TASK_REAL_CRED_OFF, &real_cred,
                     sizeof(real_cred)) ||
        refresh_read(runtime, job->task + TASK_CRED_OFF, &cred,
                     sizeof(cred)) ||
        pid != job->pid || real_cred != job->final_cred ||
        cred != job->final_cred)
        return TAS305_KRW_REFRESH_FAIL_TASK;
    result->gate_bits |= TAS305_KRW_REFRESH_GATE_TASK;

    struct refresh_cred_view old_cred;
    struct refresh_tasksec_view old_tasksec;
    memset(&old_cred, 0, sizeof(old_cred));
    memset(&old_tasksec, 0, sizeof(old_tasksec));
    if (refresh_read_cred(runtime, job->old_cred, &old_cred) ||
        old_cred.security != job->old_security ||
        !refresh_ids_are(&old_cred, 2000U) ||
        old_cred.securebits != TAS305_SHELL_SECUREBITS ||
        old_cred.inheritable || old_cred.permitted || old_cred.effective ||
        old_cred.bounding != TAS305_SHELL_CAP_BSET || old_cred.ambient ||
        refresh_read_tasksec(runtime, job->old_tasksec, &old_tasksec) ||
        !refresh_tasksec_is(&old_tasksec, job->shell_sid, job->shell_sid))
        return TAS305_KRW_REFRESH_FAIL_OLD_CRED;
    result->gate_bits |= TAS305_KRW_REFRESH_GATE_OLD_CRED;

    struct refresh_cred_view new_cred;
    memset(&new_cred, 0, sizeof(new_cred));
    if (refresh_read_cred(runtime, job->final_cred, &new_cred) ||
        !refresh_ids_are(&new_cred, 0) || new_cred.securebits ||
        new_cred.inheritable || new_cred.bounding != job->cap_mask ||
        new_cred.ambient ||
        new_cred.permitted != (final_state ? job->cap_mask : 0U) ||
        new_cred.effective != (final_state ? job->cap_mask : 0U) ||
        !refresh_direct_object(new_cred.security,
                               job->tasksec_delta + SELINUX_TASKSEC_SIZE) ||
        new_cred.security == job->old_security ||
        new_cred.security == job->old_cred ||
        new_cred.security == job->setgid_cred ||
        new_cred.security == job->final_cred ||
        new_cred.security > UINT64_MAX - job->tasksec_delta)
        return TAS305_KRW_REFRESH_FAIL_NEW_CRED;
    result->cred = job->final_cred;
    result->security = new_cred.security;
    result->tasksec = new_cred.security + job->tasksec_delta;
    if (result->tasksec == job->old_tasksec ||
        result->tasksec == job->old_cred ||
        result->tasksec == job->setgid_cred ||
        result->tasksec == job->final_cred ||
        !refresh_direct_object(result->tasksec, SELINUX_TASKSEC_SIZE))
        return TAS305_KRW_REFRESH_FAIL_NEW_TASKSEC;
    result->gate_bits |= TAS305_KRW_REFRESH_GATE_NEW_CRED;

    struct refresh_tasksec_view new_tasksec;
    memset(&new_tasksec, 0, sizeof(new_tasksec));
    uint32_t expected_sid = final_state ? job->shell_sid : job->target_sid;
    if (refresh_read_tasksec(runtime, result->tasksec, &new_tasksec) ||
        !refresh_tasksec_is(&new_tasksec, job->shell_sid, expected_sid))
        return TAS305_KRW_REFRESH_FAIL_NEW_TASKSEC;
    result->gate_bits |= TAS305_KRW_REFRESH_GATE_NEW_TASKSEC;
    if (final_state) result->gate_bits |= TAS305_KRW_REFRESH_GATE_FINAL;
    return TAS305_KRW_REFRESH_FAIL_NONE;
}

static int refresh_checked_write(struct broker_runtime *runtime,
                                 uint64_t address, const void *before,
                                 const void *after, size_t length) {
    unsigned char observed[sizeof(uint64_t)];
    if (!before || !after || !length || length > sizeof(observed) ||
        refresh_read(runtime, address, observed, length) ||
        memcmp(observed, before, length) ||
        refresh_write(runtime, address, after, length) ||
        refresh_read(runtime, address, observed, length) ||
        memcmp(observed, after, length))
        return -1;
    return 0;
}

static int refresh_rollback(
    struct broker_runtime *runtime,
    const struct tas305_krw_root_refresh_job *job,
    const struct tas305_krw_root_refresh_result *observed) {
    const uint64_t zero64 = 0;
    uint64_t verify64 = UINT64_MAX;
    uint64_t real_cred = 0, cred = 0;
    uint32_t verify32 = UINT32_MAX;
    if (!observed->cred || !observed->tasksec ||
        refresh_read(runtime, job->task + TASK_REAL_CRED_OFF, &real_cred,
                     sizeof(real_cred)) ||
        refresh_read(runtime, job->task + TASK_CRED_OFF, &cred,
                     sizeof(cred)) ||
        real_cred != job->final_cred || cred != job->final_cred ||
        refresh_write(runtime, observed->cred + CRED_CAP_EFFECTIVE_OFF,
                      &zero64, sizeof(zero64)) ||
        refresh_write(runtime, observed->tasksec + SELINUX_SID_OFF,
                      &job->target_sid, sizeof(job->target_sid)) ||
        refresh_write(runtime, observed->cred + CRED_CAP_PERMITTED_OFF,
                      &zero64, sizeof(zero64)) ||
        refresh_read(runtime, observed->cred + CRED_CAP_EFFECTIVE_OFF,
                     &verify64, sizeof(verify64)) || verify64 ||
        refresh_read(runtime, observed->cred + CRED_CAP_PERMITTED_OFF,
                     &verify64, sizeof(verify64)) || verify64 ||
        refresh_read(runtime, observed->tasksec + SELINUX_SID_OFF,
                     &verify32, sizeof(verify32)) ||
        verify32 != job->target_sid)
        return -1;
    struct tas305_krw_root_refresh_result rollback;
    return refresh_observe(runtime, job, 0, &rollback) ==
                   TAS305_KRW_REFRESH_FAIL_NONE
               ? 0 : -1;
}

static _Noreturn void refresh_publish_failure(
    struct broker_runtime *runtime, uint32_t failure,
    const struct tas305_krw_root_refresh_result *partial) {
    struct root_refresh_shared *shared = runtime->refresh_shared;
    struct tas305_krw_root_refresh_result result;
    memset(&result, 0, sizeof(result));
    if (partial) result = *partial;
    result.failure = failure;
    shared->result = result;
    atomic_store_explicit(&shared->state, ROOT_REFRESH_FAILED,
                          memory_order_release);
    printf("KRW_ROOT_REFRESH failed=%u gates=0x%x cred=0x%016llx "
           "security=0x%016llx tasksec=0x%016llx\n",
           failure, result.gate_bits, (unsigned long long)result.cred,
           (unsigned long long)result.security,
           (unsigned long long)result.tasksec);
    broker_park();
}

static int refresh_wait_expired(const struct timespec *start,
                                unsigned timeout_ms) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    int64_t elapsed = (int64_t)(now.tv_sec - start->tv_sec) * 1000LL +
                      (now.tv_nsec - start->tv_nsec) / 1000000LL;
    return elapsed >= (int64_t)timeout_ms;
}

static void broker_root_refresh_wait(struct broker_runtime *runtime) {
    struct root_refresh_shared *shared = runtime->refresh_shared;
    struct timespec start;
    if (!shared) broker_park();
    if (clock_gettime(CLOCK_MONOTONIC, &start))
        refresh_publish_failure(runtime,
                                TAS305_KRW_REFRESH_FAIL_SHARED_STATE, NULL);
    const struct timespec nap = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        uint32_t state = atomic_load_explicit(&shared->state,
                                              memory_order_acquire);
        if (state == ROOT_REFRESH_CANCEL) {
            memset(&shared->job, 0, sizeof(shared->job));
            memset(&shared->result, 0, sizeof(shared->result));
            atomic_store_explicit(&shared->state, ROOT_REFRESH_IDLE,
                                  memory_order_release);
            return;
        }
        if (state == ROOT_REFRESH_RUN) break;
        if (state != ROOT_REFRESH_READY)
            refresh_publish_failure(
                runtime, TAS305_KRW_REFRESH_FAIL_SHARED_STATE, NULL);
        int expired = refresh_wait_expired(&start, ROOT_REFRESH_WAIT_MS);
        if (expired)
            refresh_publish_failure(
                runtime, expired < 0 ?
                    TAS305_KRW_REFRESH_FAIL_SHARED_STATE :
                    TAS305_KRW_REFRESH_FAIL_WAIT_TIMEOUT,
                NULL);
        (void)nanosleep(&nap, NULL);
    }
    atomic_store_explicit(&shared->state, ROOT_REFRESH_WORKING,
                          memory_order_release);
    struct tas305_krw_root_refresh_job job = shared->job;
    struct tas305_krw_root_refresh_result observed;
    uint32_t failure = refresh_observe(runtime, &job, 0, &observed);
    if (failure != TAS305_KRW_REFRESH_FAIL_NONE)
        refresh_publish_failure(runtime, failure, &observed);

    uint64_t permitted = observed.cred + CRED_CAP_PERMITTED_OFF;
    uint64_t effective = observed.cred + CRED_CAP_EFFECTIVE_OFF;
    uint64_t sid = observed.tasksec + SELINUX_SID_OFF;
    if (protected_write(runtime, permitted, sizeof(uint64_t)) ||
        protected_write(runtime, effective, sizeof(uint64_t)) ||
        protected_write(runtime, sid, sizeof(uint32_t)) ||
        !kbase_mmap_bridge_address_supported(runtime->text_base, permitted,
                                             sizeof(uint64_t), 1) ||
        !kbase_mmap_bridge_address_supported(runtime->text_base, effective,
                                             sizeof(uint64_t), 1) ||
        !kbase_mmap_bridge_address_supported(runtime->text_base, sid,
                                             sizeof(uint32_t), 1))
        refresh_publish_failure(
            runtime, TAS305_KRW_REFRESH_FAIL_PROTECTED_RANGE, &observed);

    const uint64_t zero64 = 0;
    if (refresh_checked_write(runtime, permitted, &zero64, &job.cap_mask,
                              sizeof(job.cap_mask))) {
        if (refresh_rollback(runtime, &job, &observed))
            refresh_publish_failure(
                runtime, TAS305_KRW_REFRESH_FAIL_ROLLBACK, &observed);
        refresh_publish_failure(
            runtime, TAS305_KRW_REFRESH_FAIL_WRITE_PERMITTED, &observed);
    }
    observed.gate_bits |= TAS305_KRW_REFRESH_GATE_WRITE_PERMITTED;
    if (refresh_checked_write(runtime, effective, &zero64, &job.cap_mask,
                              sizeof(job.cap_mask))) {
        if (refresh_rollback(runtime, &job, &observed))
            refresh_publish_failure(
                runtime, TAS305_KRW_REFRESH_FAIL_ROLLBACK, &observed);
        refresh_publish_failure(
            runtime, TAS305_KRW_REFRESH_FAIL_WRITE_EFFECTIVE, &observed);
    }
    observed.gate_bits |= TAS305_KRW_REFRESH_GATE_WRITE_EFFECTIVE;
    if (refresh_checked_write(runtime, sid, &job.target_sid, &job.shell_sid,
                              sizeof(job.shell_sid))) {
        if (refresh_rollback(runtime, &job, &observed))
            refresh_publish_failure(
                runtime, TAS305_KRW_REFRESH_FAIL_ROLLBACK, &observed);
        refresh_publish_failure(runtime, TAS305_KRW_REFRESH_FAIL_WRITE_SID,
                                &observed);
    }
    observed.gate_bits |= TAS305_KRW_REFRESH_GATE_WRITE_SID;

    struct tas305_krw_root_refresh_result verified;
    failure = refresh_observe(runtime, &job, 1, &verified);
    verified.gate_bits |= observed.gate_bits;
    if (failure != TAS305_KRW_REFRESH_FAIL_NONE) {
        if (refresh_rollback(runtime, &job, &observed))
            refresh_publish_failure(
                runtime, TAS305_KRW_REFRESH_FAIL_ROLLBACK, &observed);
        if (!verified.cred) verified.cred = observed.cred;
        if (!verified.security) verified.security = observed.security;
        if (!verified.tasksec) verified.tasksec = observed.tasksec;
        refresh_publish_failure(runtime,
                                TAS305_KRW_REFRESH_FAIL_FINAL_VERIFY,
                                &verified);
    }
    verified.failure = TAS305_KRW_REFRESH_FAIL_NONE;
    shared->result = verified;
    atomic_store_explicit(&shared->state, ROOT_REFRESH_DONE_OK,
                          memory_order_release);
    printf("KRW_ROOT_REFRESH verified gates=0x%x cred=0x%016llx "
           "security=0x%016llx tasksec=0x%016llx\n",
           verified.gate_bits, (unsigned long long)verified.cred,
           (unsigned long long)verified.security,
           (unsigned long long)verified.tasksec);
}

static uint32_t broker_verify_root_refresh(
    struct broker_runtime *runtime,
    struct tas305_krw_root_refresh_result *observed) {
    struct root_refresh_shared *shared = runtime->refresh_shared;
    if (!shared || atomic_load_explicit(&shared->state,
                                        memory_order_acquire) !=
                       ROOT_REFRESH_DONE_OK)
        return TAS305_KRW_REFRESH_FAIL_SHARED_STATE;
    struct tas305_krw_root_refresh_job job = shared->job;
    uint32_t failure = refresh_observe(runtime, &job, 1, observed);
    if (failure != TAS305_KRW_REFRESH_FAIL_NONE) return failure;
    const struct tas305_krw_root_refresh_result *expected = &shared->result;
    if (observed->cred != expected->cred ||
        observed->security != expected->security ||
        observed->tasksec != expected->tasksec)
        return TAS305_KRW_REFRESH_FAIL_POST_VERIFY;
    return TAS305_KRW_REFRESH_FAIL_NONE;
}

static int capture_linear_text_alias(struct broker_runtime *runtime) {
    uint64_t memstart = 0, kimage_voffset = 0;
    ssize_t mem_got = kbase_page_access_read(&runtime->access,
                                             runtime->text_base + OFF_MEMSTART_ADDR,
                                             &memstart, sizeof(memstart));
    ssize_t kvo_got = kbase_page_access_read(&runtime->access,
                                             runtime->text_base + OFF_KIMAGE_VOFFSET,
                                             &kimage_voffset, sizeof(kimage_voffset));
    /* ALIAS_FALLBACK: on builds where the two data symbols moved, derive them
     * from platform constants instead of trusting the image read.  memstart is 0
     * on this SoC (DRAM base) and the kernel text is loaded at phys 0x80000. */
    if (mem_got != (ssize_t)sizeof(memstart) || (memstart & 0xffffU)) {
        memstart = 0;
        mem_got = (ssize_t)sizeof(memstart);
    }
    if (kvo_got != (ssize_t)sizeof(kimage_voffset) || !kimage_voffset ||
        runtime->text_base < kimage_voffset) {
        kimage_voffset = runtime->text_base - 0x80000ULL;
        kvo_got = (ssize_t)sizeof(kimage_voffset);
    }
    /* Boot-scoped diagnostic: memstart_addr and kimage_voffset are the only two
     * values needed to derive the linear alias of the kernel image.  Printing
     * them lets an out-of-band observer address image objects through the linear
     * map even when the in-broker capture refuses to commit the alias. */
    fprintf(stderr,
            "ALIAS_DIAG text=0x%016llx mem_got=%lld memstart=0x%016llx "
            "kvo_got=%lld kimage_voffset=0x%016llx\n",
            (unsigned long long)runtime->text_base, (long long)mem_got,
            (unsigned long long)memstart, (long long)kvo_got,
            (unsigned long long)kimage_voffset);
    if (mem_got != (ssize_t)sizeof(memstart) ||
        kvo_got != (ssize_t)sizeof(kimage_voffset) ||
        (memstart & 0xffffU) || !kimage_voffset ||
        runtime->text_base < kimage_voffset) {
        fprintf(stderr, "ALIAS_DIAG stage=early_capture\n");
        return -1;
    }
    uint64_t physical_text = runtime->text_base - kimage_voffset;
    if (physical_text < memstart) {
        fprintf(stderr, "ALIAS_DIAG stage=phys_below_memstart\n");
        return -1;
    }
    uint64_t delta = physical_text - memstart;
    uint64_t alias = TAS305_LINEAR_START + delta;
    fprintf(stderr,
            "ALIAS_DIAG phys_text=0x%016llx delta=0x%016llx alias=0x%016llx "
            "supported=%d\n",
            (unsigned long long)physical_text, (unsigned long long)delta,
            (unsigned long long)alias,
            kbase_mmap_bridge_address_supported(runtime->text_base, alias,
                                                TAS305_KIMAGE_END_OFF, 0));
    if (delta >= TAS305_LINEAR_END - TAS305_LINEAR_START ||
        delta > UINT64_MAX - TAS305_LINEAR_START)
        return -1;
    if (!kbase_mmap_bridge_address_supported(
            runtime->text_base, alias, TAS305_KIMAGE_END_OFF, 0))
        return -1;
    runtime->linear_text_alias = alias;
    fprintf(stderr, "ALIAS_DIAG stage=committed\n");
    return 0;
}

static int broker_restore(struct broker_runtime *runtime) {
    if (runtime->stage < TAS305_KRW_STAGE_RECOVERY_READY ||
        kbase_page_access_restore(&runtime->access) ||
        kbase_page_access_finish(&runtime->access))
        return -1;
    if (close(runtime->ashmem_fd)) return -1;
    runtime->ashmem_fd = -1;
    runtime->stage = TAS305_KRW_STAGE_CLOSED;
    return 0;
}

static _Noreturn void broker_restore_and_exit(struct broker_runtime *runtime,
                                               int code) {
    if (runtime->listener_fd >= 0) {
        (void)close(runtime->listener_fd);
        runtime->listener_fd = -1;
    }
    if (broker_restore(runtime)) broker_park();
    (void)close(runtime->socket_fd);
    _exit(code);
}

static _Noreturn void broker_protocol_abort(struct broker_runtime *runtime) {
    if (runtime->stage >= TAS305_KRW_STAGE_RECOVERY_READY) {
        if (broker_restore(runtime)) broker_park();
        (void)close(runtime->socket_fd);
        _exit(1);
    }
    /* UNARMED is intentionally ambiguous: W1 may already have changed the
     * shared fop before OPEN_AFTER_W1 reached this process.  Closing or
     * guessing a mapping here could destroy the only recovery owner. */
    broker_park();
}

static int broker_reply(struct broker_runtime *runtime, int fd,
                        const struct tas305_krw_request *request, int status,
                        const void *value, size_t length) {
    struct tas305_krw_response response;
    memset(&response, 0, sizeof(response));
    response.magic = TAS305_KRW_MAGIC;
    response.version = TAS305_KRW_VERSION;
    response.op = request->op;
    response.sequence = request->sequence;
    response.status = status;
    response.stage = (uint32_t)runtime->stage;
    if (value && length <= sizeof(response.value)) {
        memcpy(response.value, value, length);
        response.length = (uint32_t)length;
    }
    return exact_send(fd, &response, sizeof(response));
}

static int request_valid(struct broker_runtime *runtime,
                         const struct tas305_krw_request *request) {
    return request->magic == TAS305_KRW_MAGIC &&
           request->version == TAS305_KRW_VERSION &&
           request->sequence == runtime->expected_sequence &&
           request->cookie[0] == runtime->cookie[0] &&
           request->cookie[1] == runtime->cookie[1];
}

static int create_listener(struct broker_runtime *runtime) {
    size_t name_length = strnlen(runtime->socket_name,
                                 sizeof(runtime->socket_name));
    if (!name_length || name_length >= sizeof(((struct sockaddr_un *)0)->sun_path))
        return -1;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path + 1, runtime->socket_name, name_length);
    socklen_t length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                   1U + name_length);
    if (bind(fd, (const struct sockaddr *)&address, length) ||
        listen(fd, 4)) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    runtime->listener_fd = fd;
    return 0;
}

static int client_request_valid(const struct broker_runtime *runtime,
                                const struct tas305_krw_request *request) {
    return request->magic == TAS305_KRW_MAGIC &&
           request->version == TAS305_KRW_VERSION && request->sequence &&
           request->cookie[0] == runtime->cookie[0] &&
           request->cookie[1] == runtime->cookie[1];
}

static int broker_identity_capture(struct tas305_krw_identity_report *report) {
    if (!report) return 0;
    memset(report, 0, sizeof(*report));
    uid_t uids[3] = {(uid_t)-1, (uid_t)-1, (uid_t)-1};
    gid_t gids[3] = {(gid_t)-1, (gid_t)-1, (gid_t)-1};
    long uid_result = syscall(SYS_getresuid, &uids[0], &uids[1], &uids[2]);
    long gid_result = syscall(SYS_getresgid, &gids[0], &gids[1], &gids[2]);
    for (unsigned i = 0; i < 3U; i++) {
        report->uid[i] = uids[i];
        report->gid[i] = gids[i];
    }
    if (uid_result || gid_result || uids[0] != 2000 || uids[1] != 2000 ||
        uids[2] != 2000 || gids[0] != 2000 || gids[1] != 2000 ||
        gids[2] != 2000)
        report->failures |= TAS305_KRW_ID_IDS;
    report->securebits = (int32_t)prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
    if (report->securebits != TAS305_SHELL_SECUREBITS)
        report->failures |= TAS305_KRW_ID_SECUREBITS;
    report->no_new_privs =
        (int32_t)prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    report->seccomp = (int32_t)prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (report->no_new_privs != 0 || report->seccomp != 0)
        report->failures |= TAS305_KRW_ID_PRIV_STATE;

    gid_t groups[256];
    report->group_count =
        getgroups((int)(sizeof(groups) / sizeof(groups[0])), groups);
    if (report->group_count < 0)
        report->failures |= TAS305_KRW_ID_GROUPS;
    else
        for (int i = 0; i < report->group_count; i++)
            if (groups[i] == 0) {
                report->root_group = 1;
                report->failures |= TAS305_KRW_ID_GROUPS;
            }

    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0
    };
    struct __user_cap_data_struct data[2] = {{0}};
    int cap_result = (int)syscall(SYS_capget, &header, data);
    report->inheritable = (uint64_t)data[0].inheritable |
                          ((uint64_t)data[1].inheritable << 32U);
    report->permitted = (uint64_t)data[0].permitted |
                        ((uint64_t)data[1].permitted << 32U);
    report->effective = (uint64_t)data[0].effective |
                        ((uint64_t)data[1].effective << 32U);
    if (cap_result || report->inheritable || report->permitted ||
        report->effective)
        report->failures |= TAS305_KRW_ID_CAPS;
    for (unsigned cap = 0; cap < 64U; cap++) {
        errno = 0;
        long value = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        int wanted = (int)((TAS305_SHELL_CAP_BSET >> cap) & 1U);
        if (value < 0) {
            if (errno == EINVAL && !wanted) continue;
            report->failures |= TAS305_KRW_ID_BSET;
            continue;
        }
        if (value == 1) report->bounding |= 1ULL << cap;
        if (value != wanted) report->failures |= TAS305_KRW_ID_BSET;
    }
    for (unsigned cap = 0; cap <= TAS305_CAP_LAST; cap++) {
        errno = 0;
        long value = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap,
                           0, 0);
        if (value == 1) report->ambient |= 1ULL << cap;
        if (value != 0) report->failures |= TAS305_KRW_ID_AMBIENT;
    }

    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    ssize_t got = fd >= 0 ? read(fd, report->context,
                                 sizeof(report->context) - 1U) : -1;
    int close_result = fd >= 0 ? close(fd) : -1;
    if (got > 0) {
        report->context[got] = 0;
        report->context[strcspn(report->context, "\r\n")] = 0;
    }
    if (got <= 0 || close_result ||
        strcmp(report->context, "u:r:shell:s0"))
        report->failures |= TAS305_KRW_ID_CONTEXT;
    return report->failures == 0;
}

static void broker_stop_listener(struct broker_runtime *runtime) {
    if (runtime && runtime->listener_fd >= 0) {
        (void)close(runtime->listener_fd);
        runtime->listener_fd = -1;
    }
}

static int worker_remaining_ms(const struct timespec *start) {
    struct timespec now;
    if (!start || clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    int64_t elapsed_ms =
        (int64_t)(now.tv_sec - start->tv_sec) * 1000LL +
        (int64_t)(now.tv_nsec - start->tv_nsec) / 1000000LL;
    if (elapsed_ms < 0) return -1;
    if ((uint64_t)elapsed_ms >= BROKER_WORKER_TIMEOUT_MS) return 0;
    return (int)(BROKER_WORKER_TIMEOUT_MS - (uint64_t)elapsed_ms);
}

static int worker_exact_reap(pid_t pid, int *status) {
    pid_t observed;
    do observed = waitpid(pid, status, 0); while (observed < 0 && errno == EINTR);
    return observed == pid ? 0 : -1;
}

static _Noreturn void broker_worker_child(
    struct broker_runtime *runtime, int client, int result_fd,
    enum broker_worker_kind kind, const struct broker_client_range *range,
    const unsigned char *expected, const unsigned char *replacement) {
    int failed = 0;
    if (runtime->socket_fd >= 0 && close(runtime->socket_fd)) failed = 1;
    if (runtime->listener_fd >= 0 && close(runtime->listener_fd)) failed = 1;
    if (client >= 0 && close(client)) failed = 1;
    if (runtime->refresh_shared &&
        munmap(runtime->refresh_shared, ROOT_REFRESH_SHARED_BYTES))
        failed = 1;
    runtime->refresh_shared = NULL;
    /* The VMA itself is absent because the broker parent marked it
     * MADV_DONTFORK.  Poison the copied descriptor as a second guard against
     * accidentally calling the stateful parent primitive in this process. */
    runtime->access.active = 0;
    runtime->access.recovery_mapping = MAP_FAILED;

    struct broker_worker_result result;
    memset(&result, 0, sizeof(result));
    result.magic = BROKER_WORKER_MAGIC;
    result.kind = (uint16_t)kind;
    if (failed || !range || !range->length) {
        result.status = -EIO;
    } else if (kind == BROKER_WORKER_READ) {
        ssize_t got = kbase_page_access_ephemeral_read(
            runtime->ashmem_fd, runtime->area, runtime->text_base,
            range->effective, result.value, range->length);
        if (got == (ssize_t)range->length) {
            result.length = (uint32_t)range->length;
        } else {
            result.status = -(errno ? errno : EIO);
        }
    } else if (kind == BROKER_WORKER_COMMIT && expected && replacement &&
               range->length <= TAS305_KRW_WRITE_MAX) {
        unsigned char observed[TAS305_KRW_WRITE_MAX];
        ssize_t got = kbase_page_access_ephemeral_read(
            runtime->ashmem_fd, runtime->area, runtime->text_base,
            range->effective, observed, range->length);
        if (got != (ssize_t)range->length) {
            result.status = -(errno ? errno : EIO);
        } else if (memcmp(observed, expected, range->length)) {
            result.status = -ESTALE;
        } else {
            result.flags |= BROKER_WORKER_WRITE_STARTED;
            if (kbase_page_access_ephemeral_write(
                    runtime->ashmem_fd, runtime->area, runtime->text_base,
                    range->effective, replacement, range->length) !=
                    (ssize_t)range->length ||
                kbase_page_access_ephemeral_read(
                    runtime->ashmem_fd, runtime->area, runtime->text_base,
                    range->effective, observed, range->length) !=
                    (ssize_t)range->length ||
                memcmp(observed, replacement, range->length)) {
                result.status = -(errno ? errno : EIO);
            } else {
                result.flags |= BROKER_WORKER_WRITE_VERIFIED;
            }
        }
    } else if (kind == BROKER_WORKER_ROLLBACK && expected &&
               range->length <= TAS305_KRW_WRITE_MAX) {
        unsigned char observed[TAS305_KRW_WRITE_MAX];
        result.flags |= BROKER_WORKER_WRITE_STARTED;
        if (kbase_page_access_ephemeral_write(
                runtime->ashmem_fd, runtime->area, runtime->text_base,
                range->effective, expected, range->length) !=
                (ssize_t)range->length ||
            kbase_page_access_ephemeral_read(
                runtime->ashmem_fd, runtime->area, runtime->text_base,
                range->effective, observed, range->length) !=
                (ssize_t)range->length ||
            memcmp(observed, expected, range->length)) {
            result.status = -(errno ? errno : EIO);
        } else {
            result.flags |= BROKER_WORKER_WRITE_VERIFIED;
        }
    } else {
        result.status = -EINVAL;
    }
    if (exact_send(result_fd, &result, sizeof(result))) failed = 1;
    if (close(result_fd)) failed = 1;
    _exit(failed ? 1 : 0);
}

static int broker_run_worker(
    struct broker_runtime *runtime, int client, enum broker_worker_kind kind,
    const struct broker_client_range *range, const unsigned char *expected,
    const unsigned char *replacement, int monitor_control,
    struct broker_worker_result *result) {
    int channels[2];
    int length_valid = range && range->length &&
        ((kind == BROKER_WORKER_READ &&
          range->length <= TAS305_KRW_READ_MAX) ||
         ((kind == BROKER_WORKER_COMMIT ||
           kind == BROKER_WORKER_ROLLBACK) &&
          range->length <= TAS305_KRW_WRITE_MAX));
    if (!runtime || !result || !length_valid) {
        broker_stop_listener(runtime);
        errno = EINVAL;
        return -1;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channels)) {
        broker_stop_listener(runtime);
        return -1;
    }
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        (void)close(channels[0]);
        (void)close(channels[1]);
        broker_stop_listener(runtime);
        errno = saved;
        return -1;
    }
    if (child == 0) {
        (void)close(channels[0]);
        broker_worker_child(runtime, client, channels[1], kind, range,
                            expected, replacement);
    }
    (void)close(channels[1]);

    struct timespec start;
    int received = 0, reaped = 0, wait_status = 0, abnormal = 0;
    int reap_unknown = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) abnormal = 1;
    memset(result, 0, sizeof(*result));
    while (!abnormal && (!received || !reaped)) {
        if (!reaped) {
            pid_t observed = waitpid(child, &wait_status, WNOHANG);
            if (observed == child)
                reaped = 1;
            else if (observed < 0 && errno != EINTR) {
                abnormal = 1;
                reap_unknown = 1;
            }
        }
        if (received && reaped) break;
        int remaining = worker_remaining_ms(&start);
        if (remaining <= 0) {
            errno = remaining == 0 ? ETIMEDOUT : EIO;
            abnormal = 1;
            break;
        }
        int slice = remaining > 50 ? 50 : remaining;
        struct pollfd pollfds[2] = {
            {.fd = channels[0],
             .events = received ? 0 : POLLIN | POLLHUP | POLLERR},
            {.fd = monitor_control ? runtime->socket_fd : -1,
             .events = monitor_control ? POLLIN | POLLHUP | POLLERR : 0}
        };
        int ready;
        do ready = poll(pollfds, 2, slice); while (ready < 0 && errno == EINTR);
        if (ready < 0) {
            abnormal = 1;
            break;
        }
        if (monitor_control && pollfds[1].revents) {
            errno = EPIPE;
            abnormal = 1;
            break;
        }
        if (!received && (pollfds[0].revents & POLLIN)) {
            if (exact_recv(channels[0], result, sizeof(*result)) != 0) {
                errno = EPROTO;
                abnormal = 1;
                break;
            }
            received = 1;
        } else if (!received &&
                   (pollfds[0].revents & (POLLHUP | POLLERR))) {
            errno = EPIPE;
            abnormal = 1;
            break;
        }
    }

    if (reap_unknown) {
        broker_stop_listener(runtime);
        (void)close(channels[0]);
        errno = ECHILD;
        return -2;
    }
    if (!reaped) {
        broker_stop_listener(runtime);
        (void)kill(child, SIGKILL);
        if (worker_exact_reap(child, &wait_status)) {
            (void)close(channels[0]);
            errno = ECHILD;
            return -2;
        }
        reaped = 1;
    }
    (void)close(channels[0]);
    if (abnormal || !received || !reaped || !WIFEXITED(wait_status) ||
        WEXITSTATUS(wait_status) != 0 || result->magic != BROKER_WORKER_MAGIC ||
        result->kind != (uint16_t)kind || result->reserved ||
        result->reserved2 || result->status > 0 ||
        (kind == BROKER_WORKER_READ &&
         ((result->status == 0 && result->length != range->length) ||
          (result->status != 0 && result->length != 0) || result->flags)) ||
        (kind != BROKER_WORKER_READ && result->length != 0) ||
        (result->flags & ~(BROKER_WORKER_WRITE_STARTED |
                           BROKER_WORKER_WRITE_VERIFIED)) ||
        ((result->flags & BROKER_WORKER_WRITE_VERIFIED) &&
         !(result->flags & BROKER_WORKER_WRITE_STARTED))) {
        broker_stop_listener(runtime);
        errno = EIO;
        return -1;
    }
    return 0;
}

static int broker_run_read_worker(
    struct broker_runtime *runtime, int client,
    const struct broker_client_range *range,
    struct broker_worker_result *result) {
    return broker_run_worker(runtime, client, BROKER_WORKER_READ, range, NULL,
                             NULL, 1, result);
}

static int broker_run_commit_worker(
    struct broker_runtime *runtime, int client,
    const struct broker_client_range *range, const unsigned char *before,
    const unsigned char *replacement, struct broker_worker_result *result) {
    return broker_run_worker(runtime, client, BROKER_WORKER_COMMIT, range,
                             before, replacement, 1, result);
}

static int broker_run_rollback_worker(
    struct broker_runtime *runtime, int client,
    const struct broker_client_range *range, const unsigned char *before,
    struct broker_worker_result *result) {
    return broker_run_worker(runtime, client, BROKER_WORKER_ROLLBACK, range,
                             before, NULL, 0, result);
}

static _Noreturn void broker_rollback_then_close(
    struct broker_runtime *runtime, int client,
    const struct broker_client_range *range, const unsigned char *before) {
    broker_stop_listener(runtime);
    struct broker_worker_result rollback;
    int rollback_status = broker_run_rollback_worker(
        runtime, client, range, before, &rollback);
    if (rollback_status || rollback.status ||
        rollback.flags != (BROKER_WORKER_WRITE_STARTED |
                           BROKER_WORKER_WRITE_VERIFIED))
        broker_park();
    if (broker_restore(runtime)) broker_park();
    (void)close(client);
    (void)close(runtime->socket_fd);
    _exit(1);
}

static _Noreturn void broker_armed_loop(struct broker_runtime *runtime) {
    for (;;) {
        struct pollfd pollfds[2] = {
            {.fd = runtime->socket_fd, .events = POLLIN | POLLHUP | POLLERR},
            {.fd = runtime->listener_fd, .events = POLLIN | POLLHUP | POLLERR}
        };
        int ready;
        do ready = poll(pollfds, 2, -1); while (ready < 0 && errno == EINTR);
        if (ready < 0) {
            broker_stop_listener(runtime);
            broker_restore_and_exit(runtime, 1);
        }
        if (pollfds[0].revents) {
            broker_stop_listener(runtime);
            broker_restore_and_exit(runtime, 0);
        }
        if (!(pollfds[1].revents & POLLIN)) {
            if (pollfds[1].revents) {
                broker_stop_listener(runtime);
                broker_restore_and_exit(runtime, 1);
            }
            continue;
        }
        int client;
        do client = accept4(runtime->listener_fd, NULL, NULL, SOCK_CLOEXEC);
        while (client < 0 && errno == EINTR);
        if (client < 0) {
            broker_stop_listener(runtime);
            broker_restore_and_exit(runtime, 1);
        }
        const struct timeval io_timeout = {
            .tv_sec = BROKER_CLIENT_TIMEOUT_SEC, .tv_usec = 0
        };
        if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &io_timeout,
                       sizeof(io_timeout)) ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &io_timeout,
                       sizeof(io_timeout))) {
            (void)close(client);
            continue;
        }
        struct ucred peer;
        socklen_t peer_length = sizeof(peer);
        if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer,
                       &peer_length) || peer_length != sizeof(peer) ||
            peer.pid <= 0 || peer.uid != 0) {
            (void)close(client);
            continue;
        }
        struct tas305_krw_request request;
        memset(&request, 0, sizeof(request));
        if (exact_recv(client, &request, sizeof(request)) != 0 ||
            !client_request_valid(runtime, &request)) {
            (void)close(client);
            continue;
        }
        int status = 0;
        if (request.op == TAS305_KRW_PING) {
            status = 0;
        } else if (request.op == TAS305_KRW_READ && request.length &&
                   request.length <= TAS305_KRW_READ_MAX) {
            struct broker_client_range range;
            if (broker_normalize_client_range(runtime, request.address,
                                              request.length, 0, &range)) {
                status = -(errno ? errno : EINVAL);
            } else {
                struct broker_worker_result result;
                int worker = broker_run_read_worker(runtime, client, &range,
                                                    &result);
                if (worker == -2) broker_park();
                if (worker) {
                    (void)close(client);
                    broker_restore_and_exit(runtime, 1);
                }
                status = result.status;
                if (broker_reply(runtime, client, &request, status,
                                 status ? NULL : result.value,
                                 status ? 0U : result.length)) {
                    (void)close(client);
                    broker_stop_listener(runtime);
                    broker_restore_and_exit(runtime, 1);
                }
                (void)close(client);
                continue;
            }
        } else if (request.op == TAS305_KRW_WRITE_CMP && request.length &&
                   request.length <= TAS305_KRW_WRITE_MAX) {
            struct broker_client_range range;
            if (broker_normalize_client_range(runtime, request.address,
                                              request.length, 1, &range)) {
                status = -(errno ? errno : EINVAL);
            } else {
                struct broker_worker_result read_result;
                int worker = broker_run_read_worker(runtime, client, &range,
                                                    &read_result);
                if (worker == -2) broker_park();
                if (worker) {
                    (void)close(client);
                    broker_restore_and_exit(runtime, 1);
                }
                if (read_result.status) {
                    status = read_result.status;
                } else if (memcmp(read_result.value, request.compare,
                                  request.length)) {
                    status = -ESTALE;
                } else {
                    struct broker_worker_result commit;
                    worker = broker_run_commit_worker(
                        runtime, client, &range, read_result.value,
                        request.value, &commit);
                    if (worker == -2) broker_park();
                    if (worker)
                        broker_rollback_then_close(runtime, client, &range,
                                                   read_result.value);
                    if (commit.status ||
                        commit.flags !=
                            (BROKER_WORKER_WRITE_STARTED |
                             BROKER_WORKER_WRITE_VERIFIED)) {
                        if (commit.flags & BROKER_WORKER_WRITE_STARTED)
                            broker_rollback_then_close(
                                runtime, client, &range, read_result.value);
                        status = commit.status ? commit.status : -EIO;
                    }
                }
            }
        } else if (request.op == TAS305_KRW_SHUTDOWN) {
            broker_stop_listener(runtime);
            status = broker_restore(runtime);
            if (status) broker_park();
            int reply_failed = broker_reply(runtime, client, &request, 0,
                                            NULL, 0);
            (void)close(client);
            (void)close(runtime->socket_fd);
            _exit(reply_failed ? 1 : 0);
        } else {
            status = -EPROTO;
        }
        if (broker_reply(runtime, client, &request, status, NULL, 0)) {
            (void)close(client);
            broker_stop_listener(runtime);
            broker_restore_and_exit(runtime, 1);
        }
        (void)close(client);
    }
}

static _Noreturn void broker_loop(struct broker_runtime *runtime) {
    for (;;) {
        struct tas305_krw_request request;
        memset(&request, 0, sizeof(request));
        int received = exact_recv(runtime->socket_fd, &request,
                                  sizeof(request));
        if (received == 1) {
            if (runtime->stage < TAS305_KRW_STAGE_RECOVERY_READY)
                broker_park();
            if (broker_restore(runtime)) broker_park();
            (void)close(runtime->socket_fd);
            _exit(0);
        }
        if (received || !request_valid(runtime, &request))
            broker_protocol_abort(runtime);
        runtime->expected_sequence++;
        int status = 0;
        if (request.op == TAS305_KRW_PING) {
            status = 0;
        } else if (request.op == TAS305_KRW_OPEN_AFTER_W1 &&
                   runtime->stage == TAS305_KRW_STAGE_UNARMED) {
            memset(&runtime->access, 0, sizeof(runtime->access));
            runtime->access.fd = -1;
            status = kbase_page_access_open(
                &runtime->access, runtime->ashmem_fd, runtime->area,
                runtime->file, runtime->text_base, &runtime->recovery_plan);
            if (!status) {
                runtime->stage = TAS305_KRW_STAGE_RECOVERY_READY;
                if (capture_linear_text_alias(runtime)) {
                    if (broker_restore(runtime)) broker_park();
                    (void)broker_reply(runtime, runtime->socket_fd, &request,
                                       -EINVAL, NULL, 0);
                    (void)close(runtime->socket_fd);
                    _exit(1);
                }
            }
        } else if (request.op == TAS305_KRW_CHECK_IDENTITY &&
                   runtime->stage == TAS305_KRW_STAGE_RECOVERY_READY) {
            struct tas305_krw_identity_report report;
            int identity_ok = broker_identity_capture(&report);
            printf("KRW_BROKER_IDENTITY_GATE phase=pre_setid ok=%d "
                   "fail=0x%x\n", identity_ok, report.failures);
            if (broker_reply(runtime, runtime->socket_fd, &request, 0,
                             &report, sizeof(report)))
                broker_protocol_abort(runtime);
            continue;
        } else if (request.op == TAS305_KRW_PREPARE_ROOT_REFRESH &&
                   runtime->stage == TAS305_KRW_STAGE_RECOVERY_READY) {
            struct tas305_krw_identity_report report;
            int identity_ok = broker_identity_capture(&report);
            uint32_t shared_state = atomic_load_explicit(
                &runtime->refresh_shared->state, memory_order_acquire);
            status = !identity_ok ? -EPERM :
                     shared_state != ROOT_REFRESH_IDLE ? -EBUSY : 0;
            if (!status) {
                memset(&runtime->refresh_shared->job, 0,
                       sizeof(runtime->refresh_shared->job));
                memset(&runtime->refresh_shared->result, 0,
                       sizeof(runtime->refresh_shared->result));
                atomic_store_explicit(&runtime->refresh_shared->state,
                                      ROOT_REFRESH_READY,
                                      memory_order_release);
                if (broker_reply(runtime, runtime->socket_fd, &request, 0,
                                 NULL, 0))
                    broker_protocol_abort(runtime);
                broker_root_refresh_wait(runtime);
                continue;
            }
        } else if (request.op == TAS305_KRW_VERIFY_ROOT_REFRESH &&
                   runtime->stage == TAS305_KRW_STAGE_RECOVERY_READY) {
            struct tas305_krw_root_refresh_result observed;
            memset(&observed, 0, sizeof(observed));
            uint32_t failure = broker_verify_root_refresh(runtime, &observed);
            observed.failure = failure;
            if (failure) {
                runtime->refresh_shared->result = observed;
                atomic_store_explicit(&runtime->refresh_shared->state,
                                      ROOT_REFRESH_FAILED,
                                      memory_order_release);
            }
            if (broker_reply(runtime, runtime->socket_fd, &request,
                             failure ? -EIO : 0, &observed,
                             sizeof(observed)))
                broker_protocol_abort(runtime);
            if (failure) {
                printf("KRW_ROOT_REFRESH post_verify_failed=%u gates=0x%x\n",
                       failure, observed.gate_bits);
                broker_park();
            }
            continue;
        } else if (request.op == TAS305_KRW_ARM &&
                   runtime->stage == TAS305_KRW_STAGE_RECOVERY_READY) {
            struct tas305_krw_identity_report report;
            int identity_ok = broker_identity_capture(&report);
            printf("KRW_BROKER_IDENTITY_GATE phase=arm ok=%d\n",
                   identity_ok);
            if (!identity_ok) {
                status = -EPERM;
            } else if (kbase_page_access_dontfork_recovery(
                           &runtime->access) ||
                       !runtime->refresh_shared ||
                       madvise(runtime->refresh_shared,
                               ROOT_REFRESH_SHARED_BYTES, MADV_DONTFORK)) {
                status = -(errno ? errno : EIO);
            } else {
                status = create_listener(runtime);
            }
            if (!status) {
                runtime->stage = TAS305_KRW_STAGE_ARMED;
                if (broker_reply(runtime, runtime->socket_fd, &request, 0,
                                 NULL, 0))
                    broker_restore_and_exit(runtime, 1);
                broker_armed_loop(runtime);
            }
        } else if ((request.op == TAS305_KRW_SHUTDOWN ||
                    request.op == TAS305_KRW_RESTORE) &&
                   runtime->stage >= TAS305_KRW_STAGE_RECOVERY_READY) {
            status = broker_restore(runtime);
            if (status) broker_park();
            (void)broker_reply(runtime, runtime->socket_fd, &request, 0,
                               NULL, 0);
            (void)close(runtime->socket_fd);
            _exit(0);
        } else if (request.op == TAS305_KRW_ABORT_ORIGINAL &&
                   runtime->stage == TAS305_KRW_STAGE_UNARMED) {
            errno = 0;
            if (ioctl(runtime->ashmem_fd, ASHMEM_GET_SIZE_LOCAL) < 0)
                status = -errno;
            else if (close(runtime->ashmem_fd))
                status = -errno;
            else {
                runtime->ashmem_fd = -1;
                runtime->stage = TAS305_KRW_STAGE_CLOSED;
            }
            if (status) broker_park();
            (void)broker_reply(runtime, runtime->socket_fd, &request, 0,
                               NULL, 0);
            (void)close(runtime->socket_fd);
            _exit(0);
        } else {
            status = -EPROTO;
        }
        if (broker_reply(runtime, runtime->socket_fd, &request, status,
                         NULL, 0))
            broker_protocol_abort(runtime);
    }
}

static int parent_exchange(struct tas305_krw_parent *parent, uint16_t op,
                           struct tas305_krw_response *response) {
    if (!parent || parent->control_fd < 0 || !response) return -1;
    struct tas305_krw_request request;
    memset(&request, 0, sizeof(request));
    request.magic = TAS305_KRW_MAGIC;
    request.version = TAS305_KRW_VERSION;
    request.op = op;
    request.sequence = parent->next_sequence;
    request.cookie[0] = parent->cookie[0];
    request.cookie[1] = parent->cookie[1];
    /* SOCK_SEQPACKET sends are atomic.  Advance only after a successful send
     * so a local SELinux rejection cannot desynchronize the next recovery
     * request from the broker's expected sequence. */
    if (exact_send(parent->control_fd, &request, sizeof(request))) return -1;
    parent->next_sequence++;
    if (exact_recv(parent->control_fd, response, sizeof(*response)) != 0 ||
        response->magic != TAS305_KRW_MAGIC ||
        response->version != TAS305_KRW_VERSION || response->op != op ||
        response->sequence != request.sequence || response->status)
        return -1;
    parent->stage = (int)response->stage;
    return 0;
}

int tas305_krw_broker_spawn(struct tas305_krw_parent *parent, int ashmem_fd,
                            uint64_t area, uint64_t file, uint64_t text_base,
                            const struct kbase_mmap_plan *recovery_plan) {
    if (!parent || ashmem_fd < 0 || !recovery_plan ||
        kbase_mmap_bridge_validate(recovery_plan))
        return -1;
    memset(parent, 0, sizeof(*parent));
    parent->control_fd = -1;
    if (getrandom(parent->cookie, sizeof(parent->cookie), 0) !=
        (ssize_t)sizeof(parent->cookie))
        return -1;
    if (snprintf(parent->socket_name, sizeof(parent->socket_name),
                 "gl305-%016llx%016llx",
                 (unsigned long long)parent->cookie[0],
                 (unsigned long long)parent->cookie[1]) >=
        (int)sizeof(parent->socket_name))
        return -1;

    struct root_refresh_shared *refresh_shared = mmap(
        NULL, ROOT_REFRESH_SHARED_BYTES, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (refresh_shared == MAP_FAILED) return -1;
    memset(refresh_shared, 0, ROOT_REFRESH_SHARED_BYTES);
    parent->refresh_shared = refresh_shared;

    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)) {
        int saved = errno;
        (void)munmap(refresh_shared, ROOT_REFRESH_SHARED_BYTES);
        parent->refresh_shared = NULL;
        errno = saved;
        return -1;
    }
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        close(sockets[0]);
        close(sockets[1]);
        (void)munmap(refresh_shared, ROOT_REFRESH_SHARED_BYTES);
        parent->refresh_shared = NULL;
        errno = saved;
        return -1;
    }
    if (child == 0) {
        close(sockets[0]);
        struct broker_runtime runtime;
        memset(&runtime, 0, sizeof(runtime));
        runtime.socket_fd = sockets[1];
        runtime.listener_fd = -1;
        runtime.ashmem_fd = ashmem_fd;
        runtime.area = area;
        runtime.file = file;
        runtime.text_base = text_base;
        runtime.cookie[0] = parent->cookie[0];
        runtime.cookie[1] = parent->cookie[1];
        memcpy(runtime.socket_name, parent->socket_name,
               sizeof(runtime.socket_name));
        runtime.stage = TAS305_KRW_STAGE_UNARMED;
        runtime.recovery_plan = *recovery_plan;
        runtime.access.fd = -1;
        runtime.refresh_shared = refresh_shared;
        broker_loop(&runtime);
    }
    close(sockets[1]);
    parent->control_fd = sockets[0];
    parent->pid = child;
    parent->next_sequence = 0;
    parent->stage = TAS305_KRW_STAGE_UNARMED;
    if (madvise(refresh_shared, ROOT_REFRESH_SHARED_BYTES, MADV_DONTFORK)) {
        int saved = errno;
        (void)tas305_krw_parent_abort_original(parent);
        errno = saved;
        return -1;
    }
    return 0;
}

int tas305_krw_parent_open_after_w1(struct tas305_krw_parent *parent) {
    struct tas305_krw_response response;
    return parent_exchange(parent, TAS305_KRW_OPEN_AFTER_W1, &response) ||
                   parent->stage != TAS305_KRW_STAGE_RECOVERY_READY
               ? -1 : 0;
}

int tas305_krw_parent_check_identity(struct tas305_krw_parent *parent) {
    struct tas305_krw_response response;
    if (parent_exchange(parent, TAS305_KRW_CHECK_IDENTITY, &response)) {
        puts("KRW_BROKER_IDENTITY_REPORT transport_failed");
        return -1;
    }
    if (parent->stage != TAS305_KRW_STAGE_RECOVERY_READY ||
        response.length != sizeof(struct tas305_krw_identity_report)) {
        printf("KRW_BROKER_IDENTITY_REPORT malformed stage=%d length=%u\n",
               parent->stage, response.length);
        return -1;
    }
    struct tas305_krw_identity_report report;
    memcpy(&report, response.value, sizeof(report));
    printf("KRW_BROKER_IDENTITY_REPORT fail=0x%x "
           "uid=%u/%u/%u gid=%u/%u/%u securebits=0x%x "
           "nnp=%d seccomp=%d groups=%d root_group=%u "
           "inh=0x%016llx prm=0x%016llx eff=0x%016llx "
           "bnd=0x%016llx amb=0x%016llx context=%s\n",
           report.failures, report.uid[0], report.uid[1], report.uid[2],
           report.gid[0], report.gid[1], report.gid[2],
           (unsigned)report.securebits, report.no_new_privs,
           report.seccomp, report.group_count, report.root_group,
           (unsigned long long)report.inheritable,
           (unsigned long long)report.permitted,
           (unsigned long long)report.effective,
           (unsigned long long)report.bounding,
           (unsigned long long)report.ambient, report.context);
    return report.failures ? -1 : 0;
}

int tas305_krw_parent_prepare_root_refresh(
    struct tas305_krw_parent *parent) {
    if (!parent || !parent->refresh_shared ||
        atomic_load_explicit(
            &((struct root_refresh_shared *)parent->refresh_shared)->state,
            memory_order_acquire) != ROOT_REFRESH_IDLE) {
        errno = EINVAL;
        return -1;
    }
    struct tas305_krw_response response;
    if (parent_exchange(parent, TAS305_KRW_PREPARE_ROOT_REFRESH, &response))
        return -1;
    return atomic_load_explicit(
               &((struct root_refresh_shared *)parent->refresh_shared)->state,
               memory_order_acquire) == ROOT_REFRESH_READY
               ? 0 : -1;
}

int tas305_krw_parent_cancel_root_refresh(
    struct tas305_krw_parent *parent) {
    if (!parent || !parent->refresh_shared) {
        errno = EINVAL;
        return -1;
    }
    struct root_refresh_shared *shared = parent->refresh_shared;
    uint32_t expected = ROOT_REFRESH_READY;
    if (!atomic_compare_exchange_strong_explicit(
            &shared->state, &expected, ROOT_REFRESH_CANCEL,
            memory_order_release, memory_order_acquire)) {
        errno = EBUSY;
        return -1;
    }
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    const struct timespec nap = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        if (atomic_load_explicit(&shared->state, memory_order_acquire) ==
            ROOT_REFRESH_IDLE)
            return 0;
        int expired = refresh_wait_expired(&start, ROOT_REFRESH_WAIT_MS);
        if (expired) {
            errno = expired < 0 ? EIO : ETIMEDOUT;
            return -1;
        }
        (void)nanosleep(&nap, NULL);
    }
}

static int parent_refresh_result_matches_job(
    const struct tas305_krw_root_refresh_job *job,
    const struct tas305_krw_root_refresh_result *result) {
    return job && result &&
           result->failure == TAS305_KRW_REFRESH_FAIL_NONE &&
           result->gate_bits == TAS305_KRW_REFRESH_GATE_ALL &&
           job->tasksec_delta <= 0x100U && !(job->tasksec_delta & 3U) &&
           result->cred == job->final_cred &&
           result->cred != job->old_cred &&
           result->cred != job->setgid_cred && !(result->cred & 7U) &&
           refresh_direct_object(result->cred, CRED_SIZE) &&
           result->security && !(result->security & 7U) &&
           result->security != job->old_security &&
           result->security != job->old_cred &&
           result->security != job->setgid_cred &&
           result->security != job->final_cred &&
           result->security <= UINT64_MAX - job->tasksec_delta &&
           refresh_direct_object(
               result->security,
               job->tasksec_delta + SELINUX_TASKSEC_SIZE) &&
           result->tasksec == result->security + job->tasksec_delta &&
           result->tasksec != job->old_tasksec &&
           result->tasksec != job->old_cred &&
           result->tasksec != job->setgid_cred &&
           result->tasksec != job->final_cred &&
           !(result->tasksec & 3U) &&
           refresh_direct_object(result->tasksec, SELINUX_TASKSEC_SIZE);
}

/* The DONE_OK release-store is the sole publication edge.  Re-read both
 * payloads between acquire loads so a zero return cannot be obtained from a
 * torn, stale or subsequently changed shared record. */
static int parent_refresh_accept_done_shared(
    struct root_refresh_shared *shared,
    const struct tas305_krw_root_refresh_job *published_job,
    struct tas305_krw_root_refresh_result *result) {
    if (atomic_load_explicit(&shared->state, memory_order_acquire) !=
        ROOT_REFRESH_DONE_OK)
        return -1;
    struct tas305_krw_root_refresh_job first_job = shared->job;
    struct tas305_krw_root_refresh_result first_result = shared->result;

    if (atomic_load_explicit(&shared->state, memory_order_acquire) !=
        ROOT_REFRESH_DONE_OK)
        return -1;
    struct tas305_krw_root_refresh_job second_job = shared->job;
    struct tas305_krw_root_refresh_result second_result = shared->result;

    if (atomic_load_explicit(&shared->state, memory_order_acquire) !=
            ROOT_REFRESH_DONE_OK ||
        memcmp(&first_job, &second_job, sizeof(first_job)) ||
        memcmp(&first_result, &second_result, sizeof(first_result)) ||
        memcmp(&second_job, published_job, sizeof(second_job)) ||
        !parent_refresh_result_matches_job(&second_job, &second_result))
        return -1;
    *result = second_result;
    return 0;
}

int tas305_krw_parent_run_root_refresh(
    struct tas305_krw_parent *parent,
    const struct tas305_krw_root_refresh_job *job,
    struct tas305_krw_root_refresh_result *result) {
    if (!parent || !parent->refresh_shared || !job || !result) {
        errno = EINVAL;
        return -1;
    }
    struct root_refresh_shared *shared = parent->refresh_shared;
    if (atomic_load_explicit(&shared->state, memory_order_acquire) !=
        ROOT_REFRESH_READY) {
        errno = EBUSY;
        return -1;
    }
    memset(result, 0, sizeof(*result));
    memset(&shared->result, 0, sizeof(shared->result));
    shared->job = *job;
    atomic_store_explicit(&shared->state, ROOT_REFRESH_RUN,
                          memory_order_release);

    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    const struct timespec nap = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        uint32_t state = atomic_load_explicit(&shared->state,
                                              memory_order_acquire);
        if (state == ROOT_REFRESH_DONE_OK || state == ROOT_REFRESH_FAILED) {
            if (state == ROOT_REFRESH_DONE_OK &&
                !parent_refresh_accept_done_shared(shared, job, result))
                return 0;
            if (state == ROOT_REFRESH_FAILED)
                *result = shared->result;
            else
                memset(result, 0, sizeof(*result));
            errno = EIO;
            return -1;
        }
        if (state != ROOT_REFRESH_RUN && state != ROOT_REFRESH_WORKING) {
            errno = EPROTO;
            return -1;
        }
        int expired = refresh_wait_expired(&start, ROOT_REFRESH_WAIT_MS);
        if (expired) {
            errno = expired < 0 ? EIO : ETIMEDOUT;
            return -1;
        }
        (void)nanosleep(&nap, NULL);
    }
}

int tas305_krw_parent_verify_root_refresh(
    struct tas305_krw_parent *parent,
    const struct tas305_krw_root_refresh_result *expected) {
    if (!parent || !parent->refresh_shared || !expected ||
        atomic_load_explicit(
            &((struct root_refresh_shared *)parent->refresh_shared)->state,
            memory_order_acquire) != ROOT_REFRESH_DONE_OK) {
        errno = EINVAL;
        return -1;
    }
    struct tas305_krw_response response;
    if (parent_exchange(parent, TAS305_KRW_VERIFY_ROOT_REFRESH, &response) ||
        response.length != sizeof(struct tas305_krw_root_refresh_result))
        return -1;
    struct tas305_krw_root_refresh_result observed;
    memcpy(&observed, response.value, sizeof(observed));
    const uint32_t required = TAS305_KRW_REFRESH_GATE_JOB |
        TAS305_KRW_REFRESH_GATE_TASK | TAS305_KRW_REFRESH_GATE_OLD_CRED |
        TAS305_KRW_REFRESH_GATE_NEW_CRED |
        TAS305_KRW_REFRESH_GATE_NEW_TASKSEC |
        TAS305_KRW_REFRESH_GATE_FINAL;
    if (observed.failure != TAS305_KRW_REFRESH_FAIL_NONE ||
        observed.cred != expected->cred ||
        observed.security != expected->security ||
        observed.tasksec != expected->tasksec ||
        (observed.gate_bits & required) != required) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int tas305_krw_parent_arm(struct tas305_krw_parent *parent) {
    struct tas305_krw_response response;
    return parent_exchange(parent, TAS305_KRW_ARM, &response) ||
                   parent->stage != TAS305_KRW_STAGE_ARMED
               ? -1 : 0;
}

static int parent_release_refresh_shared(struct tas305_krw_parent *parent) {
    if (!parent || !parent->refresh_shared) return 0;
    if (munmap(parent->refresh_shared, ROOT_REFRESH_SHARED_BYTES)) return -1;
    parent->refresh_shared = NULL;
    return 0;
}

int tas305_krw_parent_drop_lifeline_and_wait(
    struct tas305_krw_parent *parent) {
    if (!parent || parent->stage != TAS305_KRW_STAGE_ARMED ||
        parent->control_fd < 0 || parent->pid <= 0) {
        errno = EINVAL;
        return -1;
    }

    int control_fd = parent->control_fd;
    pid_t broker_pid = parent->pid;
    parent->control_fd = -1;

    /* The caller guarantees that no other live process owns a fork copy; in
     * the supervised-shell path the child closes its copy before exec.  This
     * close is therefore the lifetime transition.  shutdown merely wakes the
     * peer promptly and may report ENOTCONN after an external SHUTDOWN already
     * restored the broker; only its wait status is restoration evidence. */
    (void)shutdown(control_fd, SHUT_RDWR);
    (void)close(control_fd);

    int status = 0;
    pid_t observed;
    do observed = waitpid(broker_pid, &status, 0);
    while (observed < 0 && errno == EINTR);
    if (observed != broker_pid) return -1;

    parent->pid = 0;
    int unmap_result = parent_release_refresh_shared(parent);
    if (!WIFEXITED(status)) {
        errno = EIO;
        return -1;
    }
    /* Every normal broker exit after ARMED follows a successful restore;
     * restore failures park.  Exit code remains diagnostic, not proof. */
    parent->stage = TAS305_KRW_STAGE_CLOSED;
    return unmap_result ? -1 : 0;
}

static int parent_close_and_wait(struct tas305_krw_parent *parent,
                                 uint16_t op) {
    struct tas305_krw_response response;
    int failed = 0;
    if (parent->stage == TAS305_KRW_STAGE_ARMED) {
        if (op != TAS305_KRW_RESTORE ||
            shutdown(parent->control_fd, SHUT_RDWR))
            failed = 1;
    } else if (parent_exchange(parent, op, &response)) {
        failed = 1;
    }
    if (close(parent->control_fd)) failed = 1;
    parent->control_fd = -1;
    int status = 0;
    if (failed && op == TAS305_KRW_ABORT_ORIGINAL) {
        pid_t observed = waitpid(parent->pid, &status, WNOHANG);
        if (observed == parent->pid) parent->pid = 0;
        /* UNARMED and W1-in-flight are intentionally indistinguishable after
         * a protocol failure.  Never kill or close the broker's last B ref;
         * a still-live child remains parked with the recovery backing. */
        return -1;
    }
    while (waitpid(parent->pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    parent->pid = 0;
    if (parent_release_refresh_shared(parent)) failed = 1;
    return !failed && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int tas305_krw_parent_restore(struct tas305_krw_parent *parent) {
    if (parent && parent->stage == TAS305_KRW_STAGE_ARMED)
        return tas305_krw_parent_drop_lifeline_and_wait(parent);
    return parent_close_and_wait(parent, TAS305_KRW_RESTORE);
}

int tas305_krw_parent_abort_original(struct tas305_krw_parent *parent) {
    return parent_close_and_wait(parent, TAS305_KRW_ABORT_ORIGINAL);
}

void tas305_krw_cookie_hex(const uint64_t cookie[2], char out[33]) {
    if (!cookie || !out) return;
    (void)snprintf(out, 33, "%016llx%016llx",
                   (unsigned long long)cookie[0],
                   (unsigned long long)cookie[1]);
}
