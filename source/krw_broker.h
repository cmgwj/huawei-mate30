#ifndef TAS305_KRW_BROKER_H
#define TAS305_KRW_BROKER_H

#include "kbase_mmap_bridge.h"

#include <stdint.h>
#include <sys/types.h>

#define TAS305_KRW_MAGIC 0x4b525733U
#define TAS305_KRW_VERSION 1U
#define TAS305_KRW_READ_MAX 4096U
#define TAS305_KRW_WRITE_MAX 256U

enum tas305_krw_op {
    TAS305_KRW_PING = 1,
    TAS305_KRW_OPEN_AFTER_W1 = 2,
    TAS305_KRW_ARM = 3,
    TAS305_KRW_READ = 4,
    TAS305_KRW_WRITE_CMP = 5,
    TAS305_KRW_SHUTDOWN = 6,
    TAS305_KRW_ABORT_ORIGINAL = 7,
    TAS305_KRW_RESTORE = 8,
    TAS305_KRW_CHECK_IDENTITY = 9,
    TAS305_KRW_PREPARE_ROOT_REFRESH = 10,
    TAS305_KRW_VERIFY_ROOT_REFRESH = 11
};

enum tas305_krw_stage {
    TAS305_KRW_STAGE_UNARMED = 1,
    TAS305_KRW_STAGE_RECOVERY_READY = 2,
    TAS305_KRW_STAGE_ARMED = 3,
    TAS305_KRW_STAGE_CLOSED = 4,
    TAS305_KRW_STAGE_PARKED = 5
};

struct tas305_krw_request {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint64_t sequence;
    uint64_t cookie[2];
    uint64_t address;
    uint32_t length;
    uint32_t flags;
    unsigned char compare[TAS305_KRW_WRITE_MAX];
    unsigned char value[TAS305_KRW_WRITE_MAX];
};

struct tas305_krw_response {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint64_t sequence;
    int32_t status;
    uint32_t stage;
    uint32_t length;
    uint32_t reserved;
    unsigned char value[TAS305_KRW_READ_MAX];
};

enum tas305_krw_identity_failure {
    TAS305_KRW_ID_IDS = 1U << 0,
    TAS305_KRW_ID_SECUREBITS = 1U << 1,
    TAS305_KRW_ID_PRIV_STATE = 1U << 2,
    TAS305_KRW_ID_CAPS = 1U << 3,
    TAS305_KRW_ID_BSET = 1U << 4,
    TAS305_KRW_ID_AMBIENT = 1U << 5,
    TAS305_KRW_ID_GROUPS = 1U << 6,
    TAS305_KRW_ID_CONTEXT = 1U << 7
};

struct tas305_krw_identity_report {
    uint32_t failures;
    uint32_t uid[3], gid[3];
    int32_t securebits, no_new_privs, seccomp, group_count;
    uint32_t root_group;
    uint64_t inheritable, permitted, effective, bounding, ambient;
    char context[64];
};

enum tas305_krw_refresh_failure {
    TAS305_KRW_REFRESH_FAIL_NONE = 0,
    TAS305_KRW_REFRESH_FAIL_WAIT_TIMEOUT = 1,
    TAS305_KRW_REFRESH_FAIL_SHARED_STATE = 2,
    TAS305_KRW_REFRESH_FAIL_JOB = 3,
    TAS305_KRW_REFRESH_FAIL_TASK = 4,
    TAS305_KRW_REFRESH_FAIL_OLD_CRED = 5,
    TAS305_KRW_REFRESH_FAIL_NEW_CRED = 6,
    TAS305_KRW_REFRESH_FAIL_NEW_TASKSEC = 7,
    TAS305_KRW_REFRESH_FAIL_PROTECTED_RANGE = 8,
    TAS305_KRW_REFRESH_FAIL_WRITE_PERMITTED = 9,
    TAS305_KRW_REFRESH_FAIL_WRITE_EFFECTIVE = 10,
    TAS305_KRW_REFRESH_FAIL_WRITE_SID = 11,
    TAS305_KRW_REFRESH_FAIL_FINAL_VERIFY = 12,
    TAS305_KRW_REFRESH_FAIL_ROLLBACK = 13,
    TAS305_KRW_REFRESH_FAIL_POST_VERIFY = 14
};

enum tas305_krw_refresh_gate {
    TAS305_KRW_REFRESH_GATE_JOB = 1U << 0,
    TAS305_KRW_REFRESH_GATE_TASK = 1U << 1,
    TAS305_KRW_REFRESH_GATE_OLD_CRED = 1U << 2,
    TAS305_KRW_REFRESH_GATE_NEW_CRED = 1U << 3,
    TAS305_KRW_REFRESH_GATE_NEW_TASKSEC = 1U << 4,
    TAS305_KRW_REFRESH_GATE_WRITE_PERMITTED = 1U << 5,
    TAS305_KRW_REFRESH_GATE_WRITE_EFFECTIVE = 1U << 6,
    TAS305_KRW_REFRESH_GATE_WRITE_SID = 1U << 7,
    TAS305_KRW_REFRESH_GATE_FINAL = 1U << 8,
    TAS305_KRW_REFRESH_GATE_ALL = (1U << 9) - 1U
};

/* Filled only after both normal setid commits.  Publishing this structure is
 * a release-store to an anonymous shared page and therefore performs no file,
 * socket or other SELinux-mediated operation while the parent is installd. */
struct tas305_krw_root_refresh_job {
    uint32_t pid;
    uint32_t reserved;
    uint64_t task;
    uint64_t old_cred;
    uint64_t old_security;
    uint64_t old_tasksec;
    uint64_t setgid_cred;
    uint64_t final_cred;
    uint64_t tasksec_delta;
    uint64_t cap_mask;
    uint32_t shell_sid;
    uint32_t target_sid;
};

struct tas305_krw_root_refresh_result {
    uint64_t cred;
    uint64_t security;
    uint64_t tasksec;
    uint32_t failure;
    uint32_t gate_bits;
};

struct tas305_krw_parent {
    int control_fd;
    pid_t pid;
    uint64_t cookie[2];
    uint64_t next_sequence;
    int stage;
    char socket_name[64];
    void *refresh_shared;
};

/* Spawned before W/O/Q and before any PFNMAP VMA exists. */
int tas305_krw_broker_spawn(struct tas305_krw_parent *parent, int ashmem_fd,
                            uint64_t area, uint64_t file, uint64_t text_base,
                            const struct kbase_mmap_plan *recovery_plan);
int tas305_krw_parent_open_after_w1(struct tas305_krw_parent *parent);
int tas305_krw_parent_check_identity(struct tas305_krw_parent *parent);
/* PREPARE is sent while the parent is still shell.  If the following root
 * prepare is recoverable, cancel must complete before any socket recovery
 * request is sent. */
int tas305_krw_parent_prepare_root_refresh(
    struct tas305_krw_parent *parent);
int tas305_krw_parent_cancel_root_refresh(
    struct tas305_krw_parent *parent);
/* No fd, mmap, stdio, control-channel or parent_exchange operation is
 * performed by this call.  A zero return means an acquire-ordered shared
 * snapshot proved DONE_OK, failure==0, the complete nine-gate mask, the exact
 * published job and a stable result/job address relationship.  In
 * particular, the shell broker's kernel readback is then proven and the
 * parent's quiet window ends at this return. */
int tas305_krw_parent_run_root_refresh(
    struct tas305_krw_parent *parent,
    const struct tas305_krw_root_refresh_job *job,
    struct tas305_krw_root_refresh_result *result);
/* Call only after DONE_OK made the parent shell again. */
int tas305_krw_parent_verify_root_refresh(
    struct tas305_krw_parent *parent,
    const struct tas305_krw_root_refresh_result *expected);
int tas305_krw_parent_arm(struct tas305_krw_parent *parent);
/* ARMED supervisor teardown.  The supervisor is the sole control-fd owner;
 * dropping that fd makes the broker restore and exit.  Any normal broker
 * exit proves restoration completed because restore failures park instead. */
int tas305_krw_parent_drop_lifeline_and_wait(
    struct tas305_krw_parent *parent);
int tas305_krw_parent_restore(struct tas305_krw_parent *parent);
int tas305_krw_parent_abort_original(struct tas305_krw_parent *parent);
void tas305_krw_cookie_hex(const uint64_t cookie[2], char out[33]);

#endif
