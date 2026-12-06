#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_ADAPTER_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_ADAPTER_H

#include <stdint.h>

#include "avc_next_session_bootstrap_v8_phase3_bind_contract.h"

/*
 * Pure callback adapter for the Phase-3 contract.
 *
 * The published build leaves this at zero.  The adapter refuses before the
 * first callback when either this switch or the contract switch is zero.
 * No callback in this interface is implemented by the offline artifact.
 */
#ifndef AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_LIVE_PROFILE
#define AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_LIVE_PROFILE 0
#endif

#define AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_MAGIC UINT32_C(0x56334144)
#define AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_VERSION UINT32_C(1)
#define AVC_BOOTSTRAP_V8_PHASE3_NO_POSITION UINT32_MAX

enum avc_bootstrap_v8_phase3_adapter_status {
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_NEW = 0,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_REFUSED = 1,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_PREFLIGHT = 2,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_WATCHDOG_ARMED = 3,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_LEDGER_READY = 4,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_HOLD_READY = 5,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_CLEAN = 6,
    AVC_BOOTSTRAP_V8_PHASE3_ADAPTER_PARKED = 7,
};

enum avc_bootstrap_v8_phase3_mutation_result {
    AVC_BOOTSTRAP_V8_PHASE3_MUTATION_FAILED = -1,
    AVC_BOOTSTRAP_V8_PHASE3_MUTATION_NO_CHANGE = 0,
    AVC_BOOTSTRAP_V8_PHASE3_MUTATION_APPLIED = 1,
    AVC_BOOTSTRAP_V8_PHASE3_MUTATION_AMBIGUOUS = 2,
};

enum avc_bootstrap_v8_phase3_adapter_failure {
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_NONE = 0,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_PROFILE = 1,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_OPS = 2,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_PREFLIGHT = 3,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_WATCHDOG = 4,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_LEDGER = 5,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_APPLY = 6,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_APPLY_AMBIGUOUS = 7,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_APPLY_RECEIPT = 8,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_CONTRACT = 9,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_RESTORE = 10,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_RESTORE_AMBIGUOUS = 11,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_RESTORE_RECEIPT = 12,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_FINAL_RECEIPT = 13,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_DISARM = 14,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_RELEASE = 15,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_WATCHDOG_AMBIGUOUS = 16,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_WATCHDOG_RECEIPT = 17,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_LEDGER_AMBIGUOUS = 18,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_LEDGER_RECEIPT = 19,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_LEASE_RECEIPT = 20,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_DISARM_AMBIGUOUS = 21,
    AVC_BOOTSTRAP_V8_PHASE3_FAILURE_RELEASE_AMBIGUOUS = 22,
};

struct avc_bootstrap_v8_phase3_adapter_profile {
    uint32_t magic;
    uint32_t version;
    uint32_t live_profile;
    uint32_t do_not_run;
    uint64_t profile_digest;
    uint64_t artifact_manifest_digest;
    uint64_t expected_session_digest;
    uint64_t expected_core_artifact_digest;
    uint64_t expected_manager_cert_digest;
    uint64_t expected_manager_uid_digest;
    uint64_t expected_requester_uid_digest;
    uint64_t expected_owner_lease_digest;
    uint64_t expected_watchdog_digest;
    uint64_t expected_phase2_ledger_digest;
    uint64_t expected_recovery_ledger_digest;
    uint64_t expected_namespace_owner_digest;
    uint64_t plan_digest[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
};

struct avc_bootstrap_v8_phase3_adapter_key_receipt {
    uint32_t semantic;
    uint32_t ssid;
    uint32_t tsid;
    uint16_t tclass;
    uint16_t reserved;
    uint32_t permission;
    uint32_t original_allowed;
    uint64_t receipt_digest;
};

struct avc_bootstrap_v8_phase3_adapter_object_receipt {
    uint32_t baseline_kind;
    uint32_t reserved;
    uint64_t identity_digest;
    uint64_t authority_digest;
    uint64_t absence_digest;
};

struct avc_bootstrap_v8_phase3_adapter_db_baseline {
    uint64_t path_digest;
    uint64_t session_digest;
    uint64_t parent_identity_digest;
    uint64_t content_digest;
    uint64_t owner_group_digest;
    uint64_t context_digest;
    uint64_t size;
    uint64_t dev;
    uint64_t ino;
    uint64_t mnt_ns_inode;
    uint64_t mount_id;
    uint64_t generation_digest;
    uint64_t policy_baseline_digest;
    uint64_t absence_digest;
    uint32_t mode;
    uint32_t reserved;
};

struct avc_bootstrap_v8_phase3_adapter_preflight {
    uint64_t receipt_digest;
    uint64_t profile_digest;
    uint64_t artifact_manifest_digest;
    uint64_t session_digest;
    uint64_t core_artifact_digest;
    uint64_t manager_cert_digest;
    uint64_t manager_uid_digest;
    uint64_t requester_uid_digest;
    uint64_t owner_lease_digest;
    uint64_t watchdog_digest;
    uint64_t phase2_ledger_digest;
    uint64_t recovery_ledger_digest;
    uint64_t namespace_owner_digest;
    uint64_t daemon_absence_digest;

    uint64_t source_mount_id;
    uint64_t target_mount_id;
    uint64_t source_path_digest;
    uint64_t target_path_digest;
    uint64_t target_baseline_digest;
    uint32_t source_tmpfs;
    uint32_t source_noexec;
    uint32_t source_mode;
    uint32_t target_unmounted;

    struct avc_bootstrap_v8_phase3_adapter_key_receipt
        keys[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];
    struct avc_bootstrap_v8_phase3_adapter_object_receipt
        objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT];
    struct avc_bootstrap_v8_phase3_adapter_db_baseline db;
};

struct avc_bootstrap_v8_phase3_adapter_owner_lease_receipt {
    uint32_t exact;
    uint32_t held;
    uint64_t owner_lease_digest;
    uint64_t owner_identity_digest;
    uint64_t lease_identity_digest;
    uint64_t lease_generation_digest;
    uint64_t absence_digest;
    uint64_t receipt_digest;
};

struct avc_bootstrap_v8_phase3_adapter_watchdog_receipt {
    uint32_t exact;
    uint32_t armed;
    uint64_t owner_lease_digest;
    uint64_t watchdog_digest;
    uint64_t watchdog_pid_start_digest;
    uint64_t phase2_ledger_digest;
    uint64_t recovery_ledger_digest;
    uint64_t ledger_generation_digest;
    uint64_t absence_digest;
    uint64_t receipt_digest;
};

struct avc_bootstrap_v8_phase3_adapter_plan_receipt {
    uint32_t position;
    uint32_t plan_kind;
    uint32_t exact;
    uint32_t durable;
    uint64_t plan_digest;
    uint64_t owner_lease_digest;
    uint64_t recovery_ledger_digest;
    uint64_t ledger_generation_digest;
    uint64_t receipt_digest;
};

/*
 * One opaque read-only receipt shape is used for both apply verification and
 * restore verification.  Fields not selected by the plan position must be
 * zero in a live implementation; the adapter only consumes the fields named
 * by that plan.
 */
struct avc_bootstrap_v8_phase3_adapter_step_receipt {
    uint32_t position;
    uint32_t plan_kind;
    uint32_t exact;
    uint32_t absent;
    uint64_t plan_digest;
    uint64_t identity_digest;
    uint64_t auxiliary_digest;
    uint64_t absence_digest;
    uint32_t allowed;
    uint32_t mode;

    uint64_t source_mount_id;
    uint64_t target_mount_id;
    uint64_t alias_mount_id;
    uint64_t source_path_digest;
    uint64_t target_path_digest;
    uint64_t source_workspace_identity_digest;
    uint64_t alias_workspace_identity_digest;
    uint64_t source_core_dev;
    uint64_t source_core_ino;
    uint64_t alias_core_dev;
    uint64_t alias_core_ino;
    uint64_t alias_core_path_digest;
    uint64_t target_baseline_digest;

    uint64_t owner_digest;
    uint64_t owner_alias_mount_id;
    uint64_t init_pid_start_digest;
    uint64_t init_mnt_ns_inode;
    uint64_t init_mountinfo_alias_digest;
    uint64_t init_workspace_identity_digest;
    uint64_t manager_pid_start_digest;
    uint64_t manager_mnt_ns_inode;
    uint64_t manager_mountinfo_alias_digest;
    uint64_t manager_workspace_identity_digest;
    uint64_t visibility_receipt_digest;

    uint64_t requester_pid_start_digest;
    uint64_t requester_mnt_ns_inode;
    uint64_t requester_mountinfo_alias_digest;
    uint64_t requester_workspace_identity_digest;

    uint64_t daemon_dev;
    uint64_t daemon_ino;
    uint64_t client_dev;
    uint64_t client_ino;
    uint64_t proc_exe_path_digest;
    uint64_t daemon_pid_start_digest;
    uint64_t socket_identity_digest;

    uint64_t db_content_digest;
    uint64_t db_owner_group_digest;
    uint64_t db_context_digest;
    uint64_t db_size;
    uint64_t db_dev;
    uint64_t db_ino;
    uint64_t db_mnt_ns_inode;
    uint64_t db_mount_id;
    uint64_t db_generation_digest;
    uint64_t db_policy_digest;

    uint64_t manager_cert_digest;
    uint64_t manager_uid_digest;
    uint64_t requester_uid_digest;
    uint64_t allow_roundtrip_digest;
    uint64_t deny_roundtrip_digest;
    uint64_t cache_wait_receipt_digest;
    uint64_t generation_digest;
    uint64_t readback_receipt_digest;
};

/* Read callbacks are contractually observation-only. */
struct avc_bootstrap_v8_phase3_adapter_read_ops {
    int (*capture_preflight)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_preflight *receipt_out);
    int (*capture_owner_lease_receipt)(
        void *opaque, uint32_t expected_held,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_owner_lease_receipt
            *receipt_out);
    int (*capture_watchdog_receipt)(
        void *opaque, uint32_t expected_armed,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_watchdog_receipt *receipt_out);
    int (*capture_recovery_plan_receipt)(
        void *opaque, uint32_t position,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_plan_receipt *receipt_out);
    int (*capture_apply_receipt)(
        void *opaque, uint32_t position,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        struct avc_bootstrap_v8_phase3_adapter_step_receipt *receipt_out);
    int (*capture_restore_receipt)(
        void *opaque, uint32_t position,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        struct avc_bootstrap_v8_phase3_adapter_step_receipt *receipt_out);
    int (*capture_final_receipt)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        uint32_t clean, uint64_t *receipt_digest_out);
};

/* Mutating callbacks have no implementation in the offline artifact.
 * Every int return uses enum avc_bootstrap_v8_phase3_mutation_result.
 * FAILED and NO_CHANGE are permitted only when the implementation has
 * independently established that no state changed; partial or unknown state
 * must return AMBIGUOUS and leave the owner/watchdog parked. */
struct avc_bootstrap_v8_phase3_adapter_mutating_ops {
    int (*arm_watchdog)(void *opaque, uint64_t owner_lease_digest,
                        uint64_t watchdog_digest,
                        uint64_t phase2_ledger_digest,
                        uint64_t recovery_ledger_digest);
    int (*publish_recovery_plan)(void *opaque, uint32_t position,
                                 uint32_t plan_kind,
                                 uint64_t plan_digest);
    int (*apply_step)(void *opaque, uint32_t position, uint32_t plan_kind,
                      uint64_t plan_digest);
    int (*restore_step)(void *opaque, uint32_t position, uint32_t plan_kind,
                        uint64_t plan_digest);
    int (*disarm_watchdog)(void *opaque, uint64_t watchdog_digest,
                           uint64_t recovery_ledger_digest);
    int (*release_owner_lease)(void *opaque, uint64_t owner_lease_digest);
    void (*park)(void *opaque, uint32_t position, uint32_t reason);
};

struct avc_bootstrap_v8_phase3_adapter {
    uint32_t magic;
    uint32_t status;
    uint32_t failure_position;
    uint32_t failure_reason;
    uint32_t watchdog_armed;
    uint32_t owner_lease_held;
    uint32_t cleanup_required;
    uint32_t plans_published;
    uint32_t read_callback_count;
    uint32_t mutating_callback_count;
    uint64_t ready_receipt_digest;
    uint64_t clean_receipt_digest;
    uint64_t owner_lease_identity_digest;
    uint64_t owner_lease_generation_digest;
    uint64_t owner_lease_receipt_digest;
    uint64_t watchdog_pid_start_digest;
    uint64_t watchdog_generation_digest;
    uint64_t watchdog_receipt_digest;
    uint64_t plan_generation_digest[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
    uint64_t plan_receipt_digest[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
    struct avc_bootstrap_v8_phase3_adapter_profile profile;
    struct avc_bootstrap_v8_phase3_adapter_preflight preflight;
    struct avc_bootstrap_v8_phase3_bind_contract contract;
};

void avc_bootstrap_v8_phase3_adapter_init(
    struct avc_bootstrap_v8_phase3_adapter *adapter);

int avc_bootstrap_v8_phase3_adapter_profile_ready(
    const struct avc_bootstrap_v8_phase3_adapter_profile *profile);

int avc_bootstrap_v8_phase3_adapter_prepare(
    struct avc_bootstrap_v8_phase3_adapter *adapter,
    const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
    const struct avc_bootstrap_v8_phase3_adapter_read_ops *read_ops,
    const struct avc_bootstrap_v8_phase3_adapter_mutating_ops *mutating_ops,
    void *opaque);

int avc_bootstrap_v8_phase3_adapter_cleanup(
    struct avc_bootstrap_v8_phase3_adapter *adapter,
    const struct avc_bootstrap_v8_phase3_adapter_read_ops *read_ops,
    const struct avc_bootstrap_v8_phase3_adapter_mutating_ops *mutating_ops,
    void *opaque);

#endif
