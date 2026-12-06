#ifndef TAS305_CAPTURE_H
#define TAS305_CAPTURE_H

#include <stdint.h>
#include <sys/types.h>

struct taskcred_snapshot {
    pid_t tid;
    uint64_t task;
    uint64_t cred;
    uint64_t real_cred;
    uint64_t cap_effective_baseline;
};

struct stack_snapshot {
    pid_t tid;
    uint64_t task;
    uint64_t waiter;
    uint64_t fdset;
};

/* Both require unique, sufficient, non-conflicting samples with no loss or
 * malformed records. Perf throttle events are logged as an advisory only. */
int capture_taskcred(struct taskcred_snapshot *out);
int capture_stack(struct stack_snapshot *out);
/* Repeat only the bounded pselect stack witness on the same W pthread.
 * Avoid a second futex call after PI rollback may have left stale objects. */
int capture_select_again(pid_t expected_tid, uint64_t expected_fdset);

#endif
