#ifndef TAS305_OQ_STAGING_H
#define TAS305_OQ_STAGING_H

#include <stdatomic.h>
#include <stdint.h>
#include <sys/types.h>

/* Ordinary PI-lock staging only. This API does not perform requeue, kernel
 * address manipulation, priority-chain consumption, or cleanup of held locks.
 * Callers must keep the context and its futex words alive with O/Q threads.
 */
enum {
    OQ_UNCERTAIN = -2,
    OQ_FAILED = -1,
    OQ_OWNER_READY = 1,
    OQ_OWNER_HOLDS_L2 = 2,
    OQ_OWNER_ENTERED_L1 = 3,
    OQ_OWNER_RETURNED_L1 = 4,
    OQ_OWNER_ABORTED = 5,
    OQ_OWNER_POST_CLEANED = 6,
    OQ_QUEUE_READY = 1,
    OQ_QUEUE_ENTERED_L2 = 2,
    OQ_QUEUE_RETURNED_L2 = 3,
    OQ_QUEUE_ABORTED = 4,
    OQ_QUEUE_POST_CLEANED = 5
};

enum {
    OQ_PHASE_STAGING = 0,
    OQ_PHASE_ABORT_PRE_REQUEUE = 1,
    OQ_PHASE_REQUEUE_STARTED = 2,
    OQ_PHASE_POST_REQUEUE_CLEANUP = 3
};

struct oq_context {
    _Atomic uint32_t *l1;          /* held by W, initially zero */
    _Atomic uint32_t *l2;          /* acquired by O, initially zero */
    pid_t w_tid;                   /* W owns L1 before O enters L1 */
    _Atomic int o_tid, q_tid;
    _Atomic int o_state, q_state;
    _Atomic int go_o_lock, go_q_lock, go_o_chain;
    _Atomic int o_errno, q_errno;
    _Atomic int phase;
    _Atomic int o_l1_held, o_l2_held, q_l2_held;
    unsigned barrier_timeout_ms;
};

struct oq_thread_observation {
    pid_t tid;
    int stat_ok;
    char state;
    long proc_priority, proc_nice;
    int nice, nice_errno;
    int policy, policy_status, policy_errno;
    int policy_lines, policy_malformed, policy_read_error, policy_close_error;
    char policy_line[256];
    int cpuset_lines, cpuset_root, cpuset_errno;
    char cpuset_group[128];
};

struct oq_observation {
    int phase, o_l1_held, o_l2_held, q_l2_held;
    int owner_state, queue_state;
    int owner_errno, queue_errno;
    uint32_t l1_word, l2_word;
    struct oq_thread_observation w, o, q;
    int observable_preconditions;  /* not a GhostLock/PI-order proof */
    int major_prio_known;          /* always 0 in this observer */
};

int oq_init(struct oq_context *ctx, _Atomic uint32_t *l1,
            _Atomic uint32_t *l2, pid_t w_tid, unsigned barrier_timeout_ms);
void *oq_owner_thread(void *argument);
void *oq_queue_thread(void *argument);
int oq_wait_state(const _Atomic int *state, int desired, unsigned timeout_ms);
int oq_observe(const struct oq_context *ctx, struct oq_observation *out);
/* Mutually exclusive transitions; mark must succeed before first requeue. */
int oq_mark_requeue_started(struct oq_context *ctx);
int oq_abort_pre_requeue(struct oq_context *ctx);
/* Call after W has released L1; success permits pthread_join/free of ctx. */
int oq_wait_cleanup(const struct oq_context *ctx, unsigned timeout_ms);
/* After an independently verified stale-pi zero write, transition exactly
 * once from REQUEUE_STARTED and authorize W->O->Q normal PI handoff. */
int oq_begin_post_requeue_cleanup(struct oq_context *ctx);
int oq_wait_post_requeue_cleanup(const struct oq_context *ctx,
                                 unsigned timeout_ms);

#endif
