#define _GNU_SOURCE
#include "oq_staging.h"

#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define OQ_WAITERS_BIT 0x80000000U
#define OQ_TID_MASK 0x3fffffffU

static int normal_policy(int p) {
    return p == SCHED_OTHER || p == SCHED_BATCH;
}

static _Noreturn void park_after_lock(void) {
    const struct timespec interval = {.tv_sec = 3600, .tv_nsec = 0};
    for (;;) (void)nanosleep(&interval, NULL);
}

int oq_wait_state(const _Atomic int *state, int desired, unsigned timeout_ms) {
    if (!state || desired <= 0 || !timeout_ms) return -1;
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        int value = atomic_load_explicit(state, memory_order_acquire);
        if (value < 0) return -1;
        if (value >= desired) return 0;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        long long elapsed_ns =
            (long long)(now.tv_sec - start.tv_sec) * 1000000000LL +
            (long long)(now.tv_nsec - start.tv_nsec);
        if (elapsed_ns >= (long long)timeout_ms * 1000000LL) return -1;
        (void)nanosleep(&pause, NULL);
    }
}

static int read_stat(pid_t tid, struct oq_thread_observation *d) {
    char path[96], line[512];
    if (snprintf(path, sizeof(path), "/proc/self/task/%d/stat", tid) >=
        (int)sizeof(path)) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char *text = fgets(line, sizeof(line), f);
    int close_ok = fclose(f) == 0;
    if (!text || !close_ok) return -1;
    char *end = strrchr(line, ')');
    if (!end || end[1] != ' ' || !end[2]) return -1;
    unsigned fields = 0;
    char *save = NULL;
    for (char *tok = strtok_r(end + 2, " \t\r\n", &save), *next;
         tok; tok = next) {
        int field = 3 + (int)fields;
        if (field == 3) d->state = tok[0];
        if (field == 18 || field == 19) {
            errno = 0;
            char *tail = NULL;
            long value = strtol(tok, &tail, 10);
            if (errno || !tail || *tail) return -1;
            if (field == 18) d->proc_priority = value;
            else d->proc_nice = value;
        }
        fields++;
        next = strtok_r(NULL, " \t\r\n", &save);
        if (field >= 19) break;
    }
    if (fields < 17) return -1; /* fields 3 through 19 inclusive */
    d->stat_ok = 1;
    return 0;
}

static int read_cpuset(pid_t tid, struct oq_thread_observation *d) {
    char path[96], line[512];
    if (snprintf(path, sizeof(path), "/proc/self/task/%d/cgroup", tid) >=
        (int)sizeof(path)) { d->cpuset_errno = ENAMETOOLONG; return -1; }
    FILE *f = fopen(path, "r");
    if (!f) { d->cpuset_errno = errno; return -1; }
    while (fgets(line, sizeof(line), f)) {
        char *first = strchr(line, ':');
        char *second = first ? strchr(first + 1, ':') : NULL;
        if (!second) continue;
        *second = 0;
        const char *controllers = first + 1;
        int is_cpuset = 0;
        for (const char *p = controllers; *p;) {
            const char *end = strchr(p, ',');
            size_t length = end ? (size_t)(end - p) : strlen(p);
            if (length == 6 && memcmp(p, "cpuset", 6) == 0)
                is_cpuset = 1;
            if (!end) break;
            p = end + 1;
        }
        if (!is_cpuset) continue;
        d->cpuset_lines++;
        char *group = second + 1;
        group[strcspn(group, "\r\n")] = 0;
        (void)snprintf(d->cpuset_group, sizeof(d->cpuset_group),
                       "%s", group);
        d->cpuset_root = strcmp(group, "/") == 0;
    }
    if (ferror(f)) d->cpuset_errno = EIO;
    if (fclose(f) != 0 && !d->cpuset_errno) d->cpuset_errno = EIO;
    if (d->cpuset_lines != 1 || d->cpuset_errno) return -1;
    return 0;
}

/* The Zig 0.13 musl sched_getscheduler wrapper is an ENOSYS stub on this
 * device. Require one well-formed policy line from the live task's proc file.
 */
static int read_policy(pid_t tid, struct oq_thread_observation *d) {
    char path[96];
    int length = snprintf(path, sizeof(path), "/proc/self/task/%d/sched", tid);
    if (length < 0 || length >= (int)sizeof(path)) {
        d->policy_errno = ENAMETOOLONG;
        return -1;
    }
    FILE *f = fopen(path, "r");
    if (!f) { d->policy_errno = errno; return -1; }
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "policy", 6) != 0 ||
            (p[6] != ' ' && p[6] != '\t' && p[6] != ':')) continue;
        d->policy_lines++;
        line[strcspn(line, "\r\n")] = 0;
        (void)snprintf(d->policy_line, sizeof(d->policy_line), "%s", line);
        char *colon = strchr(p + 6, ':');
        if (!colon) { d->policy_malformed = 1; continue; }
        errno = 0;
        char *end = NULL;
        long value = strtol(colon + 1, &end, 10);
        if (errno || end == colon + 1 || value < 0 || value > INT_MAX) {
            d->policy_malformed = 1;
            continue;
        }
        while (*end == ' ' || *end == '\t') end++;
        if (*end) { d->policy_malformed = 1; continue; }
        d->policy = (int)value;
    }
    d->policy_read_error = ferror(f) != 0;
    d->policy_close_error = fclose(f) != 0;
    int ok = d->policy_lines == 1 && !d->policy_malformed &&
             !d->policy_read_error && !d->policy_close_error;
    if (!ok) d->policy_errno = d->policy_read_error ||
                                d->policy_close_error ? EIO : EINVAL;
    return ok ? 0 : -1;
}

static int observe_thread(pid_t tid, struct oq_thread_observation *d) {
    memset(d, 0, sizeof(*d));
    d->tid = tid;
    d->nice = -999;
    d->policy = -1;
    d->policy_status = -1;
    (void)snprintf(d->cpuset_group, sizeof(d->cpuset_group), "<none>");
    (void)snprintf(d->policy_line, sizeof(d->policy_line), "<none>");
    if (tid <= 0) return -1;
    int stat_ok = read_stat(tid, d) == 0;
    errno = 0;
    d->nice = getpriority(PRIO_PROCESS, tid);
    d->nice_errno = errno;
    d->policy_status = read_policy(tid, d);
    int cpuset_ok = read_cpuset(tid, d) == 0;
    return stat_ok && !d->nice_errno && !d->policy_status && cpuset_ok
               ? 0 : -1;
}

static int entry_surface(pid_t tid, int required_nice) {
    struct oq_thread_observation d;
    if (observe_thread(tid, &d)) return 0;
    return d.nice == required_nice && d.proc_nice == required_nice &&
           normal_policy(d.policy) && d.cpuset_root;
}

int oq_init(struct oq_context *ctx, _Atomic uint32_t *l1,
            _Atomic uint32_t *l2, pid_t w_tid, unsigned barrier_timeout_ms) {
    if (!ctx || !l1 || !l2 || l1 == l2 || w_tid <= 0 ||
        ((uintptr_t)l1 & 3U) || ((uintptr_t)l2 & 3U) ||
        !barrier_timeout_ms || barrier_timeout_ms > 60000) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->l1 = l1;
    ctx->l2 = l2;
    ctx->w_tid = w_tid;
    ctx->barrier_timeout_ms = barrier_timeout_ms;
    atomic_init(&ctx->o_tid, 0);
    atomic_init(&ctx->q_tid, 0);
    atomic_init(&ctx->o_state, 0);
    atomic_init(&ctx->q_state, 0);
    atomic_init(&ctx->go_o_lock, 0);
    atomic_init(&ctx->go_q_lock, 0);
    atomic_init(&ctx->go_o_chain, 0);
    atomic_init(&ctx->o_errno, 0);
    atomic_init(&ctx->q_errno, 0);
    atomic_init(&ctx->phase, OQ_PHASE_STAGING);
    atomic_init(&ctx->o_l1_held, 0);
    atomic_init(&ctx->o_l2_held, 0);
    atomic_init(&ctx->q_l2_held, 0);
    return 0;
}

int oq_mark_requeue_started(struct oq_context *ctx) {
    if (!ctx) return -1;
    int expected = OQ_PHASE_STAGING;
    return atomic_compare_exchange_strong_explicit(
        &ctx->phase, &expected, OQ_PHASE_REQUEUE_STARTED,
        memory_order_acq_rel, memory_order_acquire) ? 0 : -1;
}

int oq_abort_pre_requeue(struct oq_context *ctx) {
    if (!ctx) return -1;
    int expected = OQ_PHASE_STAGING;
    if (!atomic_compare_exchange_strong_explicit(
            &ctx->phase, &expected, OQ_PHASE_ABORT_PRE_REQUEUE,
            memory_order_acq_rel, memory_order_acquire) &&
        expected != OQ_PHASE_ABORT_PRE_REQUEUE) return -1;
    atomic_store_explicit(&ctx->go_o_lock, 1, memory_order_release);
    atomic_store_explicit(&ctx->go_q_lock, 1, memory_order_release);
    atomic_store_explicit(&ctx->go_o_chain, 1, memory_order_release);
    return 0;
}

static void mark_failed(_Atomic int *state, _Atomic int *error, int code) {
    atomic_store_explicit(error, code ? code : EPROTO, memory_order_release);
    atomic_store_explicit(state, OQ_FAILED, memory_order_release);
}

static void mark_uncertain(_Atomic int *state, _Atomic int *error, int code) {
    atomic_store_explicit(error, code ? code : EPROTO, memory_order_release);
    atomic_store_explicit(state, OQ_UNCERTAIN, memory_order_release);
}

static int owner_cleanup(struct oq_context *ctx, int owns_l1) {
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
        OQ_PHASE_ABORT_PRE_REQUEUE) return -1;
    if (owns_l1) {
        errno = 0;
        if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l1,
                    FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
            mark_failed(&ctx->o_state, &ctx->o_errno, errno);
            return -1;
        }
        atomic_store_explicit(&ctx->o_l1_held, 0, memory_order_release);
    }
    errno = 0;
    if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        return -1;
    }
    atomic_store_explicit(&ctx->o_l2_held, 0, memory_order_release);
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_ABORTED, memory_order_release);
    return 0;
}

static int queue_cleanup(struct oq_context *ctx) {
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
        OQ_PHASE_ABORT_PRE_REQUEUE) return -1;
    errno = 0;
    if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        mark_failed(&ctx->q_state, &ctx->q_errno, errno);
        return -1;
    }
    atomic_store_explicit(&ctx->q_l2_held, 0, memory_order_release);
    atomic_store_explicit(&ctx->q_state, OQ_QUEUE_ABORTED, memory_order_release);
    return 0;
}

static int owner_post_requeue_cleanup(struct oq_context *ctx) {
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
        OQ_PHASE_POST_REQUEUE_CLEANUP ||
        !atomic_load_explicit(&ctx->o_l1_held, memory_order_acquire) ||
        !atomic_load_explicit(&ctx->o_l2_held, memory_order_acquire))
        return -1;
    errno = 0;
    if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l1,
                FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        return -1;
    }
    atomic_store_explicit(&ctx->o_l1_held, 0, memory_order_release);
    errno = 0;
    if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        return -1;
    }
    atomic_store_explicit(&ctx->o_l2_held, 0, memory_order_release);
    atomic_store_explicit(&ctx->o_errno, 0, memory_order_release);
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_POST_CLEANED,
                          memory_order_release);
    return 0;
}

static int queue_post_requeue_cleanup(struct oq_context *ctx) {
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
        OQ_PHASE_POST_REQUEUE_CLEANUP ||
        !atomic_load_explicit(&ctx->q_l2_held, memory_order_acquire))
        return -1;
    errno = 0;
    if (syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        mark_failed(&ctx->q_state, &ctx->q_errno, errno);
        return -1;
    }
    atomic_store_explicit(&ctx->q_l2_held, 0, memory_order_release);
    atomic_store_explicit(&ctx->q_errno, 0, memory_order_release);
    atomic_store_explicit(&ctx->q_state, OQ_QUEUE_POST_CLEANED,
                          memory_order_release);
    return 0;
}

void *oq_owner_thread(void *argument) {
    struct oq_context *ctx = argument;
    if (!ctx) return NULL;
    pid_t self = (pid_t)syscall(SYS_gettid);
    atomic_store_explicit(&ctx->o_tid, self, memory_order_release);
    if (setpriority(PRIO_PROCESS, 0, 19) || !entry_surface(self, 19)) {
        (void)oq_abort_pre_requeue(ctx);
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        return NULL;
    }
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_READY, memory_order_release);
    int barrier = oq_wait_state(&ctx->go_o_lock, 1, ctx->barrier_timeout_ms);
    int phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    if (phase == OQ_PHASE_ABORT_PRE_REQUEUE) {
        atomic_store_explicit(&ctx->o_state, OQ_OWNER_ABORTED,
                              memory_order_release);
        return NULL;
    }
    if (barrier || phase != OQ_PHASE_STAGING ||
        !entry_surface(self, 19) ||
        atomic_load_explicit(ctx->l2, memory_order_acquire) != 0) {
        (void)oq_abort_pre_requeue(ctx);
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        return NULL;
    }
    errno = 0;
    long ret = syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                       FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
    if (ret != 0) {
        (void)oq_abort_pre_requeue(ctx);
        mark_uncertain(&ctx->o_state, &ctx->o_errno, errno);
        park_after_lock();
    }
    atomic_store_explicit(&ctx->o_l2_held, 1, memory_order_release);
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_HOLDS_L2,
                          memory_order_release);
    barrier = oq_wait_state(&ctx->go_o_chain, 1, ctx->barrier_timeout_ms);
    phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    if (phase == OQ_PHASE_ABORT_PRE_REQUEUE) {
        if (owner_cleanup(ctx, 0)) park_after_lock();
        return NULL;
    }
    if (barrier || phase != OQ_PHASE_STAGING ||
        !entry_surface(self, 19) ||
        (atomic_load_explicit(ctx->l1, memory_order_acquire) &
         OQ_TID_MASK) != (uint32_t)ctx->w_tid ||
        atomic_load_explicit(&ctx->q_state, memory_order_acquire) !=
            OQ_QUEUE_ENTERED_L2 ||
        (atomic_load_explicit(ctx->l2, memory_order_acquire) &
         (OQ_WAITERS_BIT | OQ_TID_MASK)) !=
            (OQ_WAITERS_BIT | (uint32_t)self)) {
        (void)oq_abort_pre_requeue(ctx);
        if (atomic_load_explicit(&ctx->phase, memory_order_acquire) ==
            OQ_PHASE_ABORT_PRE_REQUEUE && !owner_cleanup(ctx, 0))
            return NULL;
        mark_failed(&ctx->o_state, &ctx->o_errno, errno);
        park_after_lock();
    }
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_ENTERED_L1,
                          memory_order_release);
    errno = 0;
    ret = syscall(SYS_futex, (uint32_t *)(void *)ctx->l1,
                  FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
    if (ret != 0) {
        mark_uncertain(&ctx->o_state, &ctx->o_errno, errno);
        park_after_lock(); /* Ownership is uncertain after an error. */
    }
    atomic_store_explicit(&ctx->o_l1_held, 1, memory_order_release);
    atomic_store_explicit(&ctx->o_errno, 0, memory_order_release);
    atomic_store_explicit(&ctx->o_state, OQ_OWNER_RETURNED_L1,
                          memory_order_release);
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) ==
            OQ_PHASE_STAGING) (void)oq_abort_pre_requeue(ctx);
    phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    if (phase == OQ_PHASE_ABORT_PRE_REQUEUE &&
        !owner_cleanup(ctx, 1)) return NULL;
    if (phase == OQ_PHASE_POST_REQUEUE_CLEANUP &&
        !owner_post_requeue_cleanup(ctx)) return NULL;
    park_after_lock(); /* No cleanup after requeue or failed unlock. */
}

void *oq_queue_thread(void *argument) {
    struct oq_context *ctx = argument;
    if (!ctx) return NULL;
    pid_t self = (pid_t)syscall(SYS_gettid);
    atomic_store_explicit(&ctx->q_tid, self, memory_order_release);
    if (setpriority(PRIO_PROCESS, 0, 19) || !entry_surface(self, 19)) {
        (void)oq_abort_pre_requeue(ctx);
        mark_failed(&ctx->q_state, &ctx->q_errno, errno);
        return NULL;
    }
    atomic_store_explicit(&ctx->q_state, OQ_QUEUE_READY,
                          memory_order_release);
    int barrier = oq_wait_state(&ctx->go_q_lock, 1, ctx->barrier_timeout_ms);
    int phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    if (phase == OQ_PHASE_ABORT_PRE_REQUEUE) {
        atomic_store_explicit(&ctx->q_state, OQ_QUEUE_ABORTED,
                              memory_order_release);
        return NULL;
    }
    if (barrier || phase != OQ_PHASE_STAGING ||
        !entry_surface(self, 19) ||
        atomic_load_explicit(&ctx->o_state, memory_order_acquire) !=
            OQ_OWNER_HOLDS_L2 ||
        (atomic_load_explicit(ctx->l2, memory_order_acquire) &
         OQ_TID_MASK) != (uint32_t)atomic_load_explicit(&ctx->o_tid,
                                                        memory_order_acquire)) {
        (void)oq_abort_pre_requeue(ctx);
        mark_failed(&ctx->q_state, &ctx->q_errno, errno);
        return NULL;
    }
    atomic_store_explicit(&ctx->q_state, OQ_QUEUE_ENTERED_L2,
                          memory_order_release);
    errno = 0;
    long ret = syscall(SYS_futex, (uint32_t *)(void *)ctx->l2,
                       FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
    if (ret != 0) {
        mark_uncertain(&ctx->q_state, &ctx->q_errno, errno);
        park_after_lock(); /* Ownership is uncertain after an error. */
    }
    atomic_store_explicit(&ctx->q_l2_held, 1, memory_order_release);
    atomic_store_explicit(&ctx->q_errno, 0, memory_order_release);
    atomic_store_explicit(&ctx->q_state, OQ_QUEUE_RETURNED_L2,
                          memory_order_release);
    if (atomic_load_explicit(&ctx->phase, memory_order_acquire) ==
            OQ_PHASE_STAGING) (void)oq_abort_pre_requeue(ctx);
    phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    if (phase == OQ_PHASE_ABORT_PRE_REQUEUE && !queue_cleanup(ctx))
        return NULL;
    if (phase == OQ_PHASE_POST_REQUEUE_CLEANUP &&
        !queue_post_requeue_cleanup(ctx)) return NULL;
    park_after_lock(); /* No cleanup after requeue or failed unlock. */
}

int oq_observe(const struct oq_context *ctx, struct oq_observation *out) {
    if (!ctx || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->phase = atomic_load_explicit(&ctx->phase, memory_order_acquire);
    out->o_l1_held = atomic_load_explicit(&ctx->o_l1_held,
                                           memory_order_acquire);
    out->o_l2_held = atomic_load_explicit(&ctx->o_l2_held,
                                           memory_order_acquire);
    out->q_l2_held = atomic_load_explicit(&ctx->q_l2_held,
                                           memory_order_acquire);
    out->owner_state = atomic_load_explicit(&ctx->o_state,
                                             memory_order_acquire);
    out->queue_state = atomic_load_explicit(&ctx->q_state,
                                             memory_order_acquire);
    out->owner_errno = atomic_load_explicit(&ctx->o_errno,
                                             memory_order_acquire);
    out->queue_errno = atomic_load_explicit(&ctx->q_errno,
                                             memory_order_acquire);
    out->l1_word = atomic_load_explicit(ctx->l1, memory_order_acquire);
    out->l2_word = atomic_load_explicit(ctx->l2, memory_order_acquire);
    pid_t o_tid = atomic_load_explicit(&ctx->o_tid, memory_order_acquire);
    pid_t q_tid = atomic_load_explicit(&ctx->q_tid, memory_order_acquire);
    int w_ok = observe_thread(ctx->w_tid, &out->w) == 0;
    int o_ok = observe_thread(o_tid, &out->o) == 0;
    int q_ok = observe_thread(q_tid, &out->q) == 0;
    out->major_prio_known = 0;
    out->observable_preconditions =
        out->phase == OQ_PHASE_STAGING && w_ok && o_ok && q_ok &&
        ctx->w_tid != o_tid && ctx->w_tid != q_tid && o_tid != q_tid &&
        out->w.nice == 0 && out->o.nice == 19 && out->q.nice == 19 &&
        out->w.proc_nice == 0 && out->o.proc_nice == 19 &&
        out->q.proc_nice == 19 &&
        normal_policy(out->w.policy) && normal_policy(out->o.policy) &&
        normal_policy(out->q.policy) && out->w.cpuset_root &&
        out->o.cpuset_root && out->q.cpuset_root &&
        out->owner_state == OQ_OWNER_ENTERED_L1 &&
        out->queue_state == OQ_QUEUE_ENTERED_L2 &&
        (out->o.state == 'S' || out->o.state == 'D') &&
        (out->q.state == 'S' || out->q.state == 'D') &&
        (out->l1_word & (OQ_WAITERS_BIT | OQ_TID_MASK)) ==
            (OQ_WAITERS_BIT | (uint32_t)ctx->w_tid) &&
        (out->l2_word & (OQ_WAITERS_BIT | OQ_TID_MASK)) ==
            (OQ_WAITERS_BIT | (uint32_t)o_tid);
    return w_ok && o_ok && q_ok ? 0 : -1;
}

int oq_wait_cleanup(const struct oq_context *ctx, unsigned timeout_ms) {
    if (!ctx || !timeout_ms ||
        atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
            OQ_PHASE_ABORT_PRE_REQUEUE) return -1;
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        int o_tid = atomic_load_explicit(&ctx->o_tid, memory_order_acquire);
        int q_tid = atomic_load_explicit(&ctx->q_tid, memory_order_acquire);
        int o_state = atomic_load_explicit(&ctx->o_state,
                                            memory_order_acquire);
        int q_state = atomic_load_explicit(&ctx->q_state,
                                            memory_order_acquire);
        int o_l1 = atomic_load_explicit(&ctx->o_l1_held,
                                         memory_order_acquire);
        int o_l2 = atomic_load_explicit(&ctx->o_l2_held,
                                         memory_order_acquire);
        int q_l2 = atomic_load_explicit(&ctx->q_l2_held,
                                         memory_order_acquire);
        int o_done = !o_tid || o_state == OQ_OWNER_ABORTED ||
                     (o_state == OQ_FAILED && !o_l1 && !o_l2);
        int q_done = !q_tid || q_state == OQ_QUEUE_ABORTED ||
                     (q_state == OQ_FAILED && !q_l2);
        if (o_done && q_done && !o_l1 && !o_l2 && !q_l2 &&
            atomic_load_explicit(ctx->l1, memory_order_acquire) == 0 &&
            atomic_load_explicit(ctx->l2, memory_order_acquire) == 0)
            return 0;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        long long elapsed_ns =
            (long long)(now.tv_sec - start.tv_sec) * 1000000000LL +
            (long long)(now.tv_nsec - start.tv_nsec);
        if (elapsed_ns >= (long long)timeout_ms * 1000000LL) return -1;
        (void)nanosleep(&pause, NULL);
    }
}

int oq_begin_post_requeue_cleanup(struct oq_context *ctx) {
    if (!ctx) return -1;
    int expected = OQ_PHASE_REQUEUE_STARTED;
    return atomic_compare_exchange_strong_explicit(
               &ctx->phase, &expected, OQ_PHASE_POST_REQUEUE_CLEANUP,
               memory_order_acq_rel, memory_order_acquire)
               ? 0 : -1;
}

int oq_wait_post_requeue_cleanup(const struct oq_context *ctx,
                                 unsigned timeout_ms) {
    if (!ctx || !timeout_ms ||
        atomic_load_explicit(&ctx->phase, memory_order_acquire) !=
            OQ_PHASE_POST_REQUEUE_CLEANUP)
        return -1;
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    for (;;) {
        int o_state = atomic_load_explicit(&ctx->o_state,
                                            memory_order_acquire);
        int q_state = atomic_load_explicit(&ctx->q_state,
                                            memory_order_acquire);
        int o_l1 = atomic_load_explicit(&ctx->o_l1_held,
                                         memory_order_acquire);
        int o_l2 = atomic_load_explicit(&ctx->o_l2_held,
                                         memory_order_acquire);
        int q_l2 = atomic_load_explicit(&ctx->q_l2_held,
                                         memory_order_acquire);
        if (o_state == OQ_OWNER_POST_CLEANED &&
            q_state == OQ_QUEUE_POST_CLEANED && !o_l1 && !o_l2 && !q_l2 &&
            atomic_load_explicit(ctx->l1, memory_order_acquire) == 0 &&
            atomic_load_explicit(ctx->l2, memory_order_acquire) == 0)
            return 0;
        if (o_state < 0 || q_state < 0) return -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        long long elapsed_ns =
            (long long)(now.tv_sec - start.tv_sec) * 1000000000LL +
            (long long)(now.tv_nsec - start.tv_nsec);
        if (elapsed_ns >= (long long)timeout_ms * 1000000LL) return -1;
        (void)nanosleep(&pause, NULL);
    }
}
