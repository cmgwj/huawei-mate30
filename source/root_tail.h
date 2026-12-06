#ifndef TAS305_ROOT_TAIL_H
#define TAS305_ROOT_TAIL_H

#include "kbase_page_access.h"

#include <stdint.h>

enum root_tail_result {
    ROOT_TAIL_OK = 0,
    ROOT_TAIL_RECOVERED = -1,
    ROOT_TAIL_FATAL_PARTIAL = -2
};

enum root_tail_recovery_proof {
    ROOT_TAIL_RECOVERY_NONE = 0,
    ROOT_TAIL_RECOVERY_SHELL_ENTRY = 1,
    ROOT_TAIL_RECOVERY_ROLLBACK = 2
};

struct root_tail_transaction {
    const struct kbase_pin_span *task_span;
    const struct kbase_pin_span *cred_span;
    const struct kbase_pin_span *tasksec_span;
    uint64_t task, cred, security, tasksec, tasksec_delta, setgid_cred;
    uint64_t final_cred;
    uint64_t broker_cred, broker_security, broker_tasksec;
    uint64_t cap_mask, saved_bset, saved_effective;
    uint32_t shell_sid, target_sid, saved_sid, saved_securebits;
    enum root_tail_recovery_proof recovery_proof;
    int prepared, sid_attempted, sid_switched, setid_started, gid_committed;
    int old_cred_restored;
    int uid_committed, broker_shell_proven, finalized;
};

/* New objects published by the two normal setid commits.  On any refresh
 * failure the caller must retain every live span, the task span and the
 * parent access object, then park. */
struct root_tail_post_setid {
    struct kbase_pin_span cred_span;
    struct kbase_pin_span tasksec_span;
    uint64_t cred, security, tasksec;
    int verified;
};

/* Fully materialized before fork.  The child uses these strings only as
 * execve input and never constructs environment state after fork. */
struct root_tail_shell_exec {
    char socket_env[128];
    char cookie_env[96];
};

int root_tail_discover_cap_mask(uint64_t *mask, unsigned *last_cap);

/* Run only after stale-pi zeroing and W/O/Q joins, while the three verified
 * direct-map pin spans are still present.  Writes only securebits, cap_bset,
 * cap_effective and tasksec.sid; UID/GID and permitted/inheritable remain
 * untouched. */
int root_tail_prepare(struct root_tail_transaction *tx,
                      const struct kbase_pin_span *task_span,
                      const struct kbase_pin_span *cred_span,
                      const struct kbase_pin_span *tasksec_span,
                      uint64_t current_task, uint64_t captured_cred,
                      uint64_t captured_tasksec, uint32_t shell_sid,
                      uint32_t target_sid, uint64_t cap_mask);
/* A recoverable caller may resume fd/socket/output activity only when this
 * state-only gate accepts either the explicit shell entry proof or a fully
 * verified rollback proof. */
int root_tail_recovery_proven(const struct root_tail_transaction *tx);
/* Valid only before the target-SID write has been attempted, before any
 * setid syscall and before unmapping the pins. */
int root_tail_rollback(struct root_tail_transaction *tx);

/* Keep the old cred/tasksec spans pinned across the first normal commit.
 * setresgid publishes a new current cred; only then is the old cred restored
 * to the exact shell baseline for every pre-opened file/socket f_cred that
 * still references it.  From the successful target-SID write until the
 * broker restores shell and the parent verifies that context, this path uses
 * only syscall state and the already-pinned task/cred/tasksec objects: it
 * must not touch /proc, stdio or the broker control channel.  Any failure in
 * that interval is fatal partial and the caller must park without output. */
int root_tail_commit_gid_and_restore_open_cred(
    struct root_tail_transaction *tx);

/* Call only after the restored old cred/tasksec spans have been unmapped.
 * Publishes the final UID-zero cred and verifies the normal setuid capability
 * fixup. */
int root_tail_commit_uid(struct root_tail_transaction *tx);

/* No fd, /proc, stdio, mmap or control-channel operation is performed.  Call
 * only after tas305_krw_parent_run_root_refresh() returns zero.  Existing
 * task pins plus syscall-visible identity state must agree with the broker's
 * kernel readback before the proof and result addresses are recorded. */
int root_tail_accept_broker_refresh_noio(
    struct root_tail_transaction *tx, uint64_t expected_cred,
    uint64_t expected_security, uint64_t expected_tasksec);

/* Call only after the shell-domain broker has installed and read back the
 * final capability state and shell SID and the no-I/O acceptance gate has
 * recorded that proof.  This post-quiet function first verifies the recorded
 * result addresses, then proves current_context and creates fresh read-only
 * pins for an independent review.  It never writes kernel memory.  On failure
 * every successfully created output span remains live for fail-closed
 * parking. */
int root_tail_verify_broker_refresh(struct root_tail_transaction *tx,
                                    struct kbase_page_access *access,
                                    uint64_t expected_cred,
                                    uint64_t expected_security,
                                    uint64_t expected_tasksec,
                                    struct root_tail_post_setid *post);
int root_tail_prepare_shell_exec(struct root_tail_shell_exec *prepared,
                                 const char *socket_name,
                                 const char *cookie_hex);
_Noreturn void root_tail_exec_shell(
    const struct root_tail_shell_exec *prepared);

#endif
