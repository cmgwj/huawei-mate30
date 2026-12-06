#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_LIVE_OPS_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_LIVE_OPS_H

#include <stddef.h>
#include <stdint.h>

#include "avc_next_session_bootstrap_v8_phase3_adapter.h"

/*
 * This interface is an offline integration candidate.  The published values
 * deliberately make every public entry refuse before invoking a backend or a
 * system call.  A reviewed live build has to opt into all four independent
 * authorities; changing only one switch is insufficient.
 */
#ifndef AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_PROFILE
#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_PROFILE 0
#endif
#ifndef AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_POSIX
#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_POSIX 0
#endif
#ifndef AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_PHASE2_BRIDGE
#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_PHASE2_BRIDGE 0
#endif
#ifndef AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_ARTIFACTS
#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_ARTIFACTS 0
#endif

#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_MAGIC UINT32_C(0x56334c4f)
#define AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_VERSION UINT32_C(2)

enum avc_bootstrap_v8_phase3_live_ops_state {
    AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_NEW = 0,
    AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_BOUND = 1,
    AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_PARKED = 2,
    AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_RELEASED = 3,
    AVC_BOOTSTRAP_V8_PHASE3_LIVE_OPS_FINAL = 4,
};

/*
 * Manager-auth rev4 keeps these two receipt types as its stable typed ABI.
 * They remain deliberately incomplete here: Phase-3 only binds the type
 * identity and does not copy or reinterpret a Manager receipt.
 */
struct magisk_auth_manager_operation_receipt;
struct magisk_auth_rollback_receipt;

struct avc_bootstrap_v8_phase3_manager_txn_request {
    uint32_t interface_version;
    uint32_t restoring;
    uint32_t position;
    uint32_t plan_kind;
    uint64_t plan_digest;
    uint64_t session_digest;
    uint64_t contract_digest;
    uint64_t artifact_digest;
};

struct avc_bootstrap_v8_phase3_live_ops_config {
    uint32_t magic;
    uint32_t version;
    uint32_t live_profile;
    uint32_t do_not_run;
    uint64_t profile_digest;
    uint64_t artifact_manifest_digest;
    uint64_t session_digest;
    uint64_t core_artifact_digest;
    uint64_t manager_cert_digest;
    uint64_t manager_uid_digest;
    uint64_t requester_uid_digest;
    uint64_t phase2_owner_digest;
    uint64_t watchdog_digest;
    uint64_t phase2_ledger_digest;
    uint64_t recovery_ledger_digest;
    uint64_t namespace_owner_digest;
    uint64_t manager_auth_rev4_contract_digest;
    uint64_t manager_auth_rev4_artifact_digest;
    uint64_t plan_digest[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
};

/*
 * The backend is deliberately narrower than the adapter callbacks.  It is
 * split into observation and mutation sides so that the wrapper can fence
 * every observation with a generation counter and reject a read callback
 * that changed state.  The POSIX backend implements filesystem, bind and
 * daemon operations; Phase-2 supplies the first three key operations and the
 * existing owner/watchdog/ledger instance.
 */
struct avc_bootstrap_v8_phase3_live_backend {
    uint64_t (*mutation_generation)(void *opaque);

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
    int (*capture_plan_receipt)(
        void *opaque, uint32_t position,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_plan_receipt *receipt_out);
    int (*capture_step_receipt)(
        void *opaque, uint32_t restoring, uint32_t position,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        struct avc_bootstrap_v8_phase3_adapter_step_receipt *receipt_out);
    int (*capture_final_receipt)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        uint32_t clean, uint64_t *receipt_digest_out);

    int (*arm_watchdog)(void *opaque, uint64_t owner_lease_digest,
                        uint64_t watchdog_digest,
                        uint64_t phase2_ledger_digest,
                        uint64_t recovery_ledger_digest);
    int (*publish_plan)(void *opaque, uint32_t position, uint32_t plan_kind,
                        uint64_t plan_digest);
    int (*apply_dynamic_key)(void *opaque, uint32_t position,
                             uint64_t plan_digest);
    int (*restore_dynamic_key)(void *opaque, uint32_t position,
                               uint64_t plan_digest);
    int (*apply_object)(void *opaque, uint32_t position, uint32_t plan_kind,
                        uint64_t plan_digest);
    int (*restore_object)(void *opaque, uint32_t position,
                          uint32_t plan_kind, uint64_t plan_digest);
    int (*apply_bind)(void *opaque, uint64_t plan_digest);
    int (*restore_bind)(void *opaque, uint64_t plan_digest);
    int (*apply_db_object)(void *opaque, uint64_t plan_digest);
    int (*restore_db_object)(void *opaque, uint64_t plan_digest);
    int (*apply_manager_auth_rev4_transaction)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_manager_txn_request *request,
        struct magisk_auth_manager_operation_receipt *receipt_out);
    int (*restore_manager_auth_rev4_transaction)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_manager_txn_request *request,
        struct magisk_auth_rollback_receipt *receipt_out);
    int (*arm_socket_recovery)(void *opaque, uint64_t plan_digest);
    int (*restore_socket)(void *opaque, uint64_t plan_digest);
    int (*launch_daemon)(void *opaque, uint64_t plan_digest);
    int (*stop_daemon)(void *opaque, uint64_t plan_digest);
    int (*disarm_watchdog)(void *opaque, uint64_t watchdog_digest,
                           uint64_t recovery_ledger_digest);
    int (*release_owner_lease)(void *opaque, uint64_t owner_lease_digest);
    void (*park)(void *opaque, uint32_t position, uint32_t reason);
};

struct avc_bootstrap_v8_phase3_live_ops {
    uint32_t magic;
    uint32_t state;
    uint32_t callback_count;
    uint32_t mutation_mask;
    uint32_t parked_position;
    uint32_t parked_reason;
    uint64_t last_observed_generation;
    struct avc_bootstrap_v8_phase3_live_ops_config config;
    const struct avc_bootstrap_v8_phase3_live_backend *backend;
    void *backend_opaque;
};

void avc_bootstrap_v8_phase3_live_ops_init(
    struct avc_bootstrap_v8_phase3_live_ops *ops);

int avc_bootstrap_v8_phase3_live_ops_bind(
    struct avc_bootstrap_v8_phase3_live_ops *ops,
    const struct avc_bootstrap_v8_phase3_live_ops_config *config,
    const struct avc_bootstrap_v8_phase3_live_backend *backend,
    void *backend_opaque);

const struct avc_bootstrap_v8_phase3_adapter_read_ops *
avc_bootstrap_v8_phase3_live_read_ops(void);

const struct avc_bootstrap_v8_phase3_adapter_mutating_ops *
avc_bootstrap_v8_phase3_live_mutating_ops(void);

/* POSIX backend.  Its default build is a refusal-only non-executable object. */
#define AVC_BOOTSTRAP_V8_PHASE3_POSIX_MAGIC UINT32_C(0x56335058)
#define AVC_BOOTSTRAP_V8_PHASE3_POSIX_VERSION UINT32_C(2)
#define AVC_BOOTSTRAP_V8_PHASE3_POSIX_AUTHORITY_MAGIC UINT32_C(0x50334155)
#define AVC_BOOTSTRAP_V8_PHASE3_POSIX_AUTHORITY_VERSION UINT32_C(2)
#define AVC_BOOTSTRAP_V8_PHASE3_MANAGER_AUTH_REV4_INTERFACE_VERSION \
    UINT32_C(4)

struct avc_bootstrap_v8_phase3_posix_authority {
    uint32_t magic;
    uint32_t version;
    uint64_t artifact_digest;
    unsigned char artifact_sha256[32];
    int (*capture_authoritative_preflight)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_adapter_profile *profile,
        struct avc_bootstrap_v8_phase3_adapter_preflight *receipt_out);
    int (*capture_phase2_receipt)(
        void *opaque, uint32_t receipt_kind, uint32_t position,
        void *receipt_out, size_t receipt_size);
    int (*capture_external_step)(
        void *opaque, uint32_t restoring, uint32_t position,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        struct avc_bootstrap_v8_phase3_adapter_step_receipt *receipt_out);
    int (*capture_final_receipt)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_bind_contract *contract,
        uint32_t clean, uint64_t *receipt_digest_out);
    int (*apply_dynamic_key)(void *opaque, uint32_t position,
                             uint64_t plan_digest);
    int (*restore_dynamic_key)(void *opaque, uint32_t position,
                               uint64_t plan_digest);
    int (*apply_manager_auth_rev4_transaction)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_manager_txn_request *request,
        struct magisk_auth_manager_operation_receipt *receipt_out);
    int (*restore_manager_auth_rev4_transaction)(
        void *opaque,
        const struct avc_bootstrap_v8_phase3_manager_txn_request *request,
        struct magisk_auth_rollback_receipt *receipt_out);
    int (*arm_watchdog)(void *opaque, const uint64_t digests[4]);
    int (*publish_plan)(void *opaque, uint32_t position, uint32_t plan_kind,
                        uint64_t plan_digest);
    int (*disarm_watchdog)(void *opaque, const uint64_t digests[2]);
    int (*release_owner_lease)(void *opaque, uint64_t owner_lease_digest);
    int (*hash_fd_sha256)(void *opaque, int fd, unsigned char digest[32]);
    int (*resolve_daemon)(void *opaque, int launcher_pid,
                          int *daemon_pid_out,
                          uint64_t *daemon_start_digest_out);
    int (*stop_daemon_exact)(void *opaque, int daemon_pid,
                             uint64_t daemon_start_digest);
    void (*park)(void *opaque, uint32_t position, uint32_t reason);
};

struct avc_bootstrap_v8_phase3_posix_config {
    uint32_t magic;
    uint32_t version;
    uint32_t live_profile;
    uint32_t do_not_run;
    uint64_t session_digest;
    uint64_t profile_digest;
    uint64_t artifact_manifest_digest;
    uint64_t core_artifact_digest;
    uint64_t manager_cert_digest;
    uint64_t manager_uid_digest;
    uint64_t requester_uid_digest;
    uint64_t owner_lease_digest;
    uint64_t watchdog_digest;
    uint64_t phase2_ledger_digest;
    uint64_t recovery_ledger_digest;
    uint64_t namespace_owner_digest;
    uint64_t authority_artifact_digest;
    uint64_t authority_vtable_digest;
    uint64_t manager_auth_rev4_contract_digest;
    uint64_t manager_auth_rev4_artifact_digest;
    uint64_t object_authority_digest[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT];
    uint64_t plan_digest[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
    unsigned char core_sha256[32];
    unsigned char db_sha256[32];
    unsigned char authority_artifact_sha256[32];
    int core_artifact_fd;
    int db_template_fd;
    int authority_artifact_fd;
    int manager_pid;
    int requester_pid;
};

struct avc_bootstrap_v8_phase3_posix_context {
    uint32_t magic;
    uint32_t state;
    uint64_t mutation_generation;
    uint32_t created_mask;
    uint32_t semantic_applied_mask;
    uint32_t plan_published_mask;
    uint64_t object_identity[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT];
    uint64_t object_absence[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT];
    uint64_t bind_mount_id;
    uint64_t daemon_start_digest;
    uint64_t daemon_socket_identity;
    uint64_t daemon_exe_dev;
    uint64_t daemon_exe_ino;
    int dev_fd;
    int target_fd;
    int bind_target_fd;
    int db_parent_fd;
    int workspace_fd;
    int dot_magisk_fd;
    int device_fd;
    int daemon_pid;
    struct avc_bootstrap_v8_phase3_adapter_preflight baseline;
    struct avc_bootstrap_v8_phase3_posix_config config;
    const struct avc_bootstrap_v8_phase3_posix_authority *authority;
    void *authority_opaque;
};

void avc_bootstrap_v8_phase3_posix_init(
    struct avc_bootstrap_v8_phase3_posix_context *context);

uint64_t avc_bootstrap_v8_phase3_posix_authority_vtable_digest(
    const struct avc_bootstrap_v8_phase3_posix_authority *authority);

int avc_bootstrap_v8_phase3_posix_bind(
    struct avc_bootstrap_v8_phase3_posix_context *context,
    const struct avc_bootstrap_v8_phase3_posix_config *config,
    const struct avc_bootstrap_v8_phase3_posix_authority *authority,
    void *authority_opaque);

const struct avc_bootstrap_v8_phase3_live_backend *
avc_bootstrap_v8_phase3_posix_backend(void);

#endif
