#ifndef MAGISK_V31_1_MANAGER_AUTH_CONTRACT_H
#define MAGISK_V31_1_MANAGER_AUTH_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

/* Pure receipt/state contract.  It deliberately contains no filesystem,
 * SQLite, process, daemon, Android, or device implementation. */
#ifndef MAGISK_V31_1_MANAGER_AUTH_LIVE_PROFILE
#define MAGISK_V31_1_MANAGER_AUTH_LIVE_PROFILE 0
#endif

#define MAGISK_AUTH_MAGIC UINT32_C(0x4d413331)
#define MAGISK_AUTH_DB_VERSION 13U
#define MAGISK_AUTH_UID_OFFSET 100000
#define MAGISK_AUTH_APP_ID_MIN 10000
#define MAGISK_AUTH_APP_ID_MAX 19999
#define MAGISK_AUTH_CACHE_QUIET_NS UINT64_C(4000000000)
#define MAGISK_AUTH_MANAGER_PACKAGE_FNV64 UINT64_C(0x09f3927f8aa5f114)
#define MAGISK_AUTH_POLICY_SCHEMA_FNV64 UINT64_C(0x19f5eb33ce61dc64)
#define MAGISK_AUTH_RELEASE_DB_PATH_FNV64 UINT64_C(0xea37312e3f935f93)
#define MAGISK_AUTH_REDIRECT_DB_PATH_FNV64 UINT64_C(0x8bebc5a2336faacf)
#define MAGISK_AUTH_TAS305_CAP_LAST 40U
#define MAGISK_AUTH_TAS305_FULL_CAP_MASK UINT64_C(0x3ffffffffff)
/* FNV-1a64("u:r:magisk:s0"), pinned independently of a success probe. */
#define MAGISK_AUTH_ROOT_SELINUX_FNV64 UINT64_C(0x7f8fa127ab21cc57)

enum magisk_auth_core_kind {
    MAGISK_AUTH_CORE_RELEASE_V31_1 = 1,
    MAGISK_AUTH_CORE_DB_REDIRECT_V31_1 = 2,
};

enum magisk_auth_multiuser_mode {
    MAGISK_AUTH_MULTIUSER_OWNER_ONLY = 0,
    MAGISK_AUTH_MULTIUSER_OWNER_MANAGED = 1,
    MAGISK_AUTH_MULTIUSER_USER = 2,
};

enum magisk_auth_policy {
    MAGISK_AUTH_POLICY_QUERY = 0,
    MAGISK_AUTH_POLICY_DENY = 1,
    MAGISK_AUTH_POLICY_ALLOW = 2,
    MAGISK_AUTH_POLICY_RESTRICT = 3,
};

enum magisk_auth_stage {
    MAGISK_AUTH_STAGE_EMPTY = 0,
    MAGISK_AUTH_STAGE_PROFILE = 1,
    MAGISK_AUTH_STAGE_CLIENT_READY = 2,
    MAGISK_AUTH_STAGE_DB_BASELINE = 3,
    MAGISK_AUTH_STAGE_ALLOW_ROW = 4,
    MAGISK_AUTH_STAGE_ALLOW_QUIET = 5,
    MAGISK_AUTH_STAGE_ALLOW_PROBE = 6,
    MAGISK_AUTH_STAGE_NEGATIVE_ROW = 7,
    MAGISK_AUTH_STAGE_NEGATIVE_QUIET = 8,
    MAGISK_AUTH_STAGE_NEGATIVE_PROBE = 9,
    MAGISK_AUTH_STAGE_ROLLBACK = 10,
};

enum magisk_auth_negative_kind {
    MAGISK_AUTH_NEGATIVE_MANAGER_DELETE = 1,
    MAGISK_AUTH_NEGATIVE_EXPLICIT_DENY = 2,
};

enum magisk_auth_probe_result {
    MAGISK_AUTH_PROBE_ROOT_GRANTED = 1,
    MAGISK_AUTH_PROBE_ACCESS_DENIED = 2,
};

enum magisk_auth_manager_operation_kind {
    MAGISK_AUTH_MANAGER_OPERATION_ALLOW = 1,
    MAGISK_AUTH_MANAGER_OPERATION_DELETE = 2,
    MAGISK_AUTH_MANAGER_OPERATION_EXPLICIT_DENY = 3,
    MAGISK_AUTH_MANAGER_OPERATION_ROLLBACK = 4,
};

/* Canonical encoding: uppercase SHA-256 hex H[0..63], with word[i] equal
 * to the numeric big-endian value of H[16*i .. 16*i+15].  A collector must
 * parse hex chunks; it must not memcpy host-endian digest bytes into words. */
struct magisk_auth_sha256 {
    uint64_t word[4];
};

struct magisk_auth_profile_receipt {
    uint32_t core_kind;
    uint32_t release_build;
    uint32_t check_signature_feature;
    uint32_t check_client_feature;
    uint32_t su_check_db_feature;
    uint32_t su_restrict;
    uint32_t multiuser_mode;
    uint32_t desired_logging;
    uint32_t desired_notification;
    uint32_t manager_package_member_count;
    uint32_t target_package_member_count;
    uint32_t target_shared_uid;
    uint32_t authority_profile_version;
    uint32_t cap_last_cap;
    int32_t manager_uid;
    int32_t manager_gid;
    int32_t manager_pid;
    int32_t target_uid;
    int32_t expected_eval_uid;
    uint64_t manager_package_fnv64;
    uint64_t manager_package_lookup_receipt;
    uint64_t manager_cert_parse_receipt;
    uint64_t manager_apk_identity_digest;
    uint64_t manager_apk_ctime_digest;
    uint64_t manager_starttime_ticks;
    uint64_t manager_pid_start_digest;
    uint64_t manager_mnt_ns_digest;
    uint64_t manager_selinux_context_digest;
    uint64_t manager_atomic_identity_receipt;
    uint64_t manager_identity_record_digest;
    uint64_t authority_profile_receipt;
    uint64_t cap_last_cap_receipt;
    uint64_t root_selinux_context_receipt;
    uint64_t target_package_digest;
    uint64_t target_install_identity_digest;
    int32_t target_pid;
    int32_t daemon_pid;
    uint64_t target_starttime_ticks;
    uint64_t daemon_starttime_ticks;
    uint64_t target_pid_start_digest;
    uint64_t target_mnt_ns_digest;
    uint64_t target_selinux_context_digest;
    uint64_t daemon_pid_start_digest;
    uint64_t daemon_exe_dev;
    uint64_t daemon_exe_ino;
    uint64_t daemon_exe_identity_digest;
    uint64_t expected_root_selinux_context_digest;
    uint64_t required_cap_effective_mask;
    uint64_t required_cap_permitted_mask;
    uint64_t required_cap_bounding_mask;
    uint64_t expected_root_cap_inheritable_mask;
    uint64_t expected_root_cap_ambient_mask;
    uint64_t expected_target_cap_inheritable_mask;
    uint64_t expected_target_cap_permitted_mask;
    uint64_t expected_target_cap_effective_mask;
    uint64_t expected_target_cap_bounding_mask;
    uint64_t expected_target_cap_ambient_mask;
    uint32_t expected_root_securebits;
    uint32_t expected_root_no_new_privs;
    uint32_t expected_target_securebits;
    uint32_t expected_target_no_new_privs;
    struct magisk_auth_sha256 manager_cert_sha256;
    struct magisk_auth_sha256 trusted_cert_sha256;
    struct magisk_auth_sha256 target_cert_sha256;
    struct magisk_auth_sha256 manager_apk_sha256;
    struct magisk_auth_sha256 core_sha256;
};

struct magisk_auth_client_receipt {
    uint64_t sequence;
    int32_t requester_uid;
    int32_t reserved;
    uint64_t requester_pid_start_digest;
    uint64_t requester_mnt_ns_digest;
    uint64_t alias_path_digest;
    uint64_t alias_visibility_receipt;
    uint64_t proc_exe_receipt;
    uint64_t executable_receipt;
    uint64_t alias_dev;
    uint64_t alias_ino;
    uint64_t same_inode_receipt;
};

struct magisk_auth_policy_row {
    uint32_t present;
    int32_t uid;
    int32_t policy;
    int64_t until;
    uint32_t logging;
    uint32_t notification;
    uint64_t receipt_digest;
};

struct magisk_auth_db_snapshot {
    uint64_t sequence;
    uint64_t session_digest;
    uint64_t path_fnv64;
    uint64_t identity_digest;
    uint64_t generation_digest;
    uint64_t logical_digest;
    uint64_t sidecar_digest;
    uint64_t schema_receipt;
    uint64_t schema_fnv64;
    uint64_t dev;
    uint64_t ino;
    uint64_t mnt_ns_inode;
    uint64_t mount_id;
    uint64_t context_digest;
    uint64_t other_policy_rows_digest;
    uint32_t db_version;
    uint32_t owner_uid;
    uint32_t owner_gid;
    uint32_t mode;
    uint32_t other_policy_rows_count;
    uint32_t target_policy_rows_count;
    struct magisk_auth_policy_row target_row;
};

struct magisk_auth_manager_operation_receipt {
    uint64_t sequence;
    uint64_t monotonic_ns;
    uint64_t request_id;
    int32_t actor_pid;
    int32_t reserved_actor;
    uint64_t actor_starttime_ticks;
    uint64_t actor_pid_start_digest;
    uint64_t actor_mnt_ns_digest;
    uint64_t actor_package_lookup_receipt;
    uint64_t actor_package_fnv64;
    uint64_t actor_apk_identity_digest;
    uint64_t db_session_digest;
    uint64_t db_identity_digest;
    uint64_t db_dev;
    uint64_t db_ino;
    uint64_t db_mnt_ns_inode;
    uint64_t db_mount_id;
    uint64_t generation_before;
    uint64_t generation_after;
    uint64_t transaction_receipt;
    uint64_t snapshot_query_receipt;
    struct magisk_auth_sha256 actor_cert_sha256;
    int32_t actor_uid;
    int32_t actor_gid;
    int32_t target_eval_uid;
    uint32_t operation_kind;
    uint32_t committed;
    uint64_t actor_selinux_context_digest;
    uint64_t actor_atomic_identity_receipt;
    uint64_t actor_identity_record_digest;
};

struct magisk_auth_cache_quiet_receipt {
    uint64_t start_sequence;
    uint64_t end_sequence;
    uint64_t start_monotonic_ns;
    uint64_t end_monotonic_ns;
    uint64_t daemon_pid_start_digest;
    uint64_t target_request_counter_before;
    uint64_t target_request_counter_after;
    uint64_t total_request_counter_before;
    uint64_t total_request_counter_after;
    uint64_t complete_request_log_digest;
    uint32_t request_log_complete;
    uint32_t unattributed_request_count;
};

struct magisk_auth_probe_receipt {
    uint64_t sequence;
    uint64_t monotonic_ns;
    uint64_t request_id;
    uint64_t daemon_request_id;
    uint64_t daemon_pid_start_digest;
    int32_t app_parent_pid;
    int32_t su_client_pid;
    int32_t daemon_peer_pid;
    int32_t root_child_pid;
    uint64_t app_parent_starttime_ticks;
    uint64_t su_client_starttime_ticks;
    uint64_t daemon_peer_starttime_ticks;
    uint64_t root_child_starttime_ticks;
    uint64_t app_parent_pid_start_digest;
    uint64_t app_parent_mnt_ns_digest;
    uint64_t su_client_pid_start_digest;
    uint64_t daemon_peer_pid_start_digest;
    uint64_t parent_child_relationship_receipt;
    uint64_t daemon_peer_credential_receipt;
    uint64_t alias_dev;
    uint64_t alias_ino;
    uint64_t target_request_counter_before;
    uint64_t target_request_counter_after;
    uint64_t total_request_counter_before;
    uint64_t total_request_counter_after;
    uint64_t daemon_request_event_digest;
    uint64_t outcome_digest;
    uint64_t root_child_pid_start_digest;
    uint64_t root_child_identity_receipt;
    int32_t root_child_parent_pid;
    int32_t reserved_root_parent;
    uint64_t root_child_parent_starttime_ticks;
    uint64_t root_child_parent_pid_start_digest;
    uint64_t root_child_spawn_request_id;
    uint64_t root_child_spawn_event_digest;
    uint64_t root_child_exec_event_digest;
    uint64_t root_child_atomic_record_digest;
    uint64_t credential_parse_receipt;
    uint64_t capability_parse_receipt;
    uint64_t capability_receipt_digest;
    uint64_t observed_selinux_context_digest;
    uint64_t selinux_context_receipt;
    uint64_t no_privilege_escalation_receipt;
    uint64_t cap_inheritable;
    uint64_t cap_permitted;
    uint64_t cap_effective;
    uint64_t cap_bounding;
    uint64_t cap_ambient;
    int32_t app_parent_uid;
    int32_t su_client_uid;
    int32_t su_client_gid;
    int32_t daemon_peer_uid;
    int32_t daemon_peer_gid;
    int32_t evaluated_uid;
    int32_t observed_ruid;
    int32_t observed_euid;
    int32_t observed_suid;
    int32_t observed_fsuid;
    int32_t observed_rgid;
    int32_t observed_egid;
    int32_t observed_sgid;
    int32_t observed_fsgid;
    int32_t wire_reply;
    int32_t command_exit_status;
    uint32_t securebits;
    uint32_t no_new_privs;
    uint32_t result_kind;
    uint32_t child_spawned;
    uint32_t access_denied_receipt;
    uint32_t reserved;
};

struct magisk_auth_rollback_receipt {
    struct magisk_auth_manager_operation_receipt operation;
    uint64_t action_receipt;
    uint64_t residue_scan_receipt;
    uint64_t logical_readback_receipt;
    uint64_t sidecar_readback_receipt;
    uint64_t target_row_readback_receipt;
    uint64_t other_rows_readback_receipt;
    uint32_t residue_count;
    uint32_t reserved;
};

struct magisk_v31_1_manager_auth_contract {
    uint32_t magic;
    uint32_t parked;
    uint32_t stage;
    uint32_t negative_kind;
    uint64_t last_sequence;
    int32_t target_uid;
    int32_t target_user_id;
    int32_t target_app_id;
    int32_t eval_uid;
    int32_t manager_uid;
    uint32_t multiuser_mode;
    uint32_t desired_logging;
    uint32_t desired_notification;
    uint32_t reserved;
    uint64_t target_pid_start_digest;
    uint64_t target_mnt_ns_digest;
    uint64_t target_package_digest;
    struct magisk_auth_sha256 target_cert_sha256;
    uint64_t daemon_pid_start_digest;
    uint64_t daemon_exe_dev;
    uint64_t daemon_exe_ino;
    uint64_t rollback_receipt;
    uint64_t allow_probe_request_id;
    uint64_t allow_probe_event_digest;
    uint64_t negative_probe_request_id;
    uint64_t negative_probe_event_digest;
    uint64_t quiet_end_monotonic_ns;
    uint64_t quiet_target_counter;
    uint64_t quiet_total_counter;
    uint32_t client_ready;
    uint32_t manager_identity_ready;
    uint32_t db_baseline_ready;
    uint32_t rollback_residue_count;
    struct magisk_auth_profile_receipt profile;
    struct magisk_auth_manager_operation_receipt allow_operation;
    struct magisk_auth_manager_operation_receipt negative_operation;
    struct magisk_auth_manager_operation_receipt rollback_operation;
    struct magisk_auth_db_snapshot baseline;
    struct magisk_auth_db_snapshot current;
};

static const struct magisk_auth_sha256 MAGISK_AUTH_V31_1_APK_SHA256 = {{
    UINT64_C(0x89cefac0a318afa3), UINT64_C(0x9fb3880c45c87b03),
    UINT64_C(0x6c05bc1ebf02a7a7), UINT64_C(0x15b7f8d7c26ac6e7),
}};

static const struct magisk_auth_sha256 MAGISK_AUTH_V31_1_RELEASE_CORE_SHA256 = {{
    UINT64_C(0xfb0ba1b1f3472d34), UINT64_C(0xb8ae21edd3a69c2a),
    UINT64_C(0x44f46a3a7c34e85e), UINT64_C(0x37c6b2b57d22b9ec),
}};

static const struct magisk_auth_sha256 MAGISK_AUTH_V31_1_DB_REDIRECT_CORE_SHA256 = {{
    UINT64_C(0x31d5099128980025), UINT64_C(0xa7037f87283d4ac2),
    UINT64_C(0x02580faaf00205ed), UINT64_C(0x19d193915ed330b8),
}};

static inline int magisk_auth_sha256_equal(
    const struct magisk_auth_sha256 *left,
    const struct magisk_auth_sha256 *right) {
    if (!left || !right) return 0;
    return left->word[0] == right->word[0] &&
           left->word[1] == right->word[1] &&
           left->word[2] == right->word[2] &&
           left->word[3] == right->word[3];
}

static inline int magisk_auth_sha256_nonzero(
    const struct magisk_auth_sha256 *digest) {
    if (!digest) return 0;
    return digest->word[0] != 0U || digest->word[1] != 0U ||
           digest->word[2] != 0U || digest->word[3] != 0U;
}

static inline int magisk_auth_live_authorized(void) {
    return MAGISK_V31_1_MANAGER_AUTH_LIVE_PROFILE == 1;
}

static inline int32_t magisk_auth_app_id(int32_t uid) {
    return uid % MAGISK_AUTH_UID_OFFSET;
}

static inline int32_t magisk_auth_user_id(int32_t uid) {
    return uid / MAGISK_AUTH_UID_OFFSET;
}

static inline int magisk_auth_expected_eval_uid(
    int32_t target_uid, uint32_t mode, int32_t *eval_uid_out) {
    int32_t eval_uid;
    if (!eval_uid_out || target_uid < 0) return -1;
    if (mode == MAGISK_AUTH_MULTIUSER_OWNER_ONLY) {
        if (magisk_auth_user_id(target_uid) != 0) return -1;
        eval_uid = target_uid;
    } else if (mode == MAGISK_AUTH_MULTIUSER_OWNER_MANAGED) {
        eval_uid = magisk_auth_app_id(target_uid);
    } else if (mode == MAGISK_AUTH_MULTIUSER_USER) {
        eval_uid = target_uid;
    } else {
        return -1;
    }
    if (magisk_auth_app_id(eval_uid) < MAGISK_AUTH_APP_ID_MIN)
        eval_uid = magisk_auth_app_id(eval_uid);
    *eval_uid_out = eval_uid;
    return 0;
}

static inline int magisk_auth_reject(
    struct magisk_v31_1_manager_auth_contract *state) {
    if (state) state->parked = 1U;
    return -1;
}

static inline void magisk_auth_contract_init(
    struct magisk_v31_1_manager_auth_contract *state) {
    if (!state) return;
    *state = (struct magisk_v31_1_manager_auth_contract){
        .magic = MAGISK_AUTH_MAGIC,
        .stage = MAGISK_AUTH_STAGE_EMPTY,
    };
}

static inline int magisk_auth_valid_policy_row(
    const struct magisk_auth_policy_row *row, int32_t expected_uid) {
    if (!row || row->uid != expected_uid || !row->receipt_digest ||
        row->logging > 1U || row->notification > 1U)
        return 0;
    if (row->present == 0U)
        return row->policy == 0 && row->until == 0 &&
               row->logging == 0U && row->notification == 0U;
    if (row->present != 1U) return 0;
    return row->policy >= MAGISK_AUTH_POLICY_QUERY &&
           row->policy <= MAGISK_AUTH_POLICY_RESTRICT;
}

static inline int magisk_auth_policy_rows_equal(
    const struct magisk_auth_policy_row *left,
    const struct magisk_auth_policy_row *right) {
    if (!left || !right) return 0;
    return left->present == right->present && left->uid == right->uid &&
           left->policy == right->policy && left->until == right->until &&
           left->logging == right->logging &&
           left->notification == right->notification;
}

static inline uint64_t magisk_auth_expected_db_path(uint32_t core_kind) {
    if (core_kind == MAGISK_AUTH_CORE_RELEASE_V31_1)
        return MAGISK_AUTH_RELEASE_DB_PATH_FNV64;
    if (core_kind == MAGISK_AUTH_CORE_DB_REDIRECT_V31_1)
        return MAGISK_AUTH_REDIRECT_DB_PATH_FNV64;
    return UINT64_C(0);
}

static inline int magisk_auth_bind_profile(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_profile_receipt *receipt) {
    int32_t eval_uid = -1;
    const struct magisk_auth_sha256 *expected_core = NULL;
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_EMPTY || !receipt)
        return magisk_auth_reject(state);
    if (receipt->core_kind == MAGISK_AUTH_CORE_RELEASE_V31_1)
        expected_core = &MAGISK_AUTH_V31_1_RELEASE_CORE_SHA256;
    else if (receipt->core_kind == MAGISK_AUTH_CORE_DB_REDIRECT_V31_1)
        expected_core = &MAGISK_AUTH_V31_1_DB_REDIRECT_CORE_SHA256;
    if (!expected_core || receipt->release_build != 1U ||
        receipt->check_signature_feature != 1U ||
        receipt->check_client_feature != 1U ||
        receipt->su_check_db_feature != 1U || receipt->su_restrict != 0U ||
        receipt->desired_logging > 1U || receipt->desired_notification > 1U ||
        receipt->manager_package_member_count != 1U ||
        receipt->target_package_member_count != 1U ||
        receipt->target_shared_uid != 0U ||
         receipt->authority_profile_version != 1U ||
         receipt->cap_last_cap != MAGISK_AUTH_TAS305_CAP_LAST ||
         !receipt->authority_profile_receipt ||
         !receipt->cap_last_cap_receipt ||
         !receipt->root_selinux_context_receipt ||
        receipt->manager_package_fnv64 != MAGISK_AUTH_MANAGER_PACKAGE_FNV64 ||
        !receipt->manager_package_lookup_receipt ||
        !magisk_auth_sha256_nonzero(&receipt->manager_cert_sha256) ||
        !magisk_auth_sha256_equal(&receipt->manager_cert_sha256,
                                  &receipt->trusted_cert_sha256) ||
        !receipt->manager_cert_parse_receipt ||
        !receipt->manager_apk_identity_digest ||
        !receipt->manager_apk_ctime_digest ||
         receipt->manager_uid != receipt->manager_gid ||
         receipt->manager_pid <= 0 ||
         !receipt->manager_starttime_ticks ||
         !receipt->manager_pid_start_digest ||
         !receipt->manager_mnt_ns_digest ||
         !receipt->manager_selinux_context_digest ||
         !receipt->manager_atomic_identity_receipt ||
         !receipt->manager_identity_record_digest ||
        !receipt->target_package_digest ||
        !magisk_auth_sha256_nonzero(&receipt->target_cert_sha256) ||
        !receipt->target_install_identity_digest ||
         receipt->target_pid <= 0 || receipt->daemon_pid <= 0 ||
         receipt->manager_pid == receipt->target_pid ||
         receipt->manager_pid == receipt->daemon_pid ||
         receipt->target_pid == receipt->daemon_pid ||
        !receipt->target_starttime_ticks ||
        !receipt->daemon_starttime_ticks ||
        !receipt->target_pid_start_digest || !receipt->target_mnt_ns_digest ||
        !receipt->target_selinux_context_digest ||
        !receipt->daemon_pid_start_digest || !receipt->daemon_exe_dev ||
        !receipt->daemon_exe_ino || !receipt->daemon_exe_identity_digest ||
         receipt->manager_pid_start_digest ==
             receipt->target_pid_start_digest ||
         receipt->manager_pid_start_digest ==
             receipt->daemon_pid_start_digest ||
         receipt->target_pid_start_digest ==
             receipt->daemon_pid_start_digest ||
         receipt->manager_mnt_ns_digest == receipt->target_mnt_ns_digest ||
         receipt->expected_root_selinux_context_digest !=
             MAGISK_AUTH_ROOT_SELINUX_FNV64 ||
         receipt->expected_root_selinux_context_digest ==
             receipt->target_selinux_context_digest ||
         receipt->required_cap_effective_mask !=
             MAGISK_AUTH_TAS305_FULL_CAP_MASK ||
         receipt->required_cap_permitted_mask !=
             MAGISK_AUTH_TAS305_FULL_CAP_MASK ||
         receipt->required_cap_bounding_mask !=
             MAGISK_AUTH_TAS305_FULL_CAP_MASK ||
         receipt->expected_root_cap_inheritable_mask != 0U ||
         receipt->expected_root_cap_ambient_mask != 0U ||
         receipt->expected_root_securebits != 0U ||
         receipt->expected_root_no_new_privs != 0U ||
        receipt->expected_target_no_new_privs > 1U ||
        !magisk_auth_sha256_equal(&receipt->manager_apk_sha256,
                                  &MAGISK_AUTH_V31_1_APK_SHA256) ||
        !magisk_auth_sha256_equal(&receipt->core_sha256, expected_core) ||
        receipt->manager_uid < MAGISK_AUTH_APP_ID_MIN ||
        receipt->target_uid < MAGISK_AUTH_APP_ID_MIN ||
        magisk_auth_app_id(receipt->manager_uid) < MAGISK_AUTH_APP_ID_MIN ||
        magisk_auth_app_id(receipt->target_uid) < MAGISK_AUTH_APP_ID_MIN ||
        magisk_auth_app_id(receipt->manager_uid) > MAGISK_AUTH_APP_ID_MAX ||
        magisk_auth_app_id(receipt->target_uid) > MAGISK_AUTH_APP_ID_MAX ||
        magisk_auth_app_id(receipt->manager_uid) ==
            magisk_auth_app_id(receipt->target_uid) ||
        magisk_auth_expected_eval_uid(receipt->target_uid,
                                      receipt->multiuser_mode,
                                      &eval_uid) != 0 ||
        eval_uid != receipt->expected_eval_uid ||
        magisk_auth_user_id(receipt->manager_uid) !=
            magisk_auth_user_id(eval_uid))
        return magisk_auth_reject(state);
    state->profile = *receipt;
    state->target_uid = receipt->target_uid;
    state->target_user_id = magisk_auth_user_id(receipt->target_uid);
    state->target_app_id = magisk_auth_app_id(receipt->target_uid);
    state->eval_uid = eval_uid;
    state->manager_uid = receipt->manager_uid;
    state->multiuser_mode = receipt->multiuser_mode;
    state->desired_logging = receipt->desired_logging;
    state->desired_notification = receipt->desired_notification;
    state->target_pid_start_digest = receipt->target_pid_start_digest;
    state->target_mnt_ns_digest = receipt->target_mnt_ns_digest;
    state->target_package_digest = receipt->target_package_digest;
    state->target_cert_sha256 = receipt->target_cert_sha256;
    state->daemon_pid_start_digest = receipt->daemon_pid_start_digest;
    state->daemon_exe_dev = receipt->daemon_exe_dev;
    state->daemon_exe_ino = receipt->daemon_exe_ino;
    state->manager_identity_ready = 1U;
    state->stage = MAGISK_AUTH_STAGE_PROFILE;
    return 0;
}

/* This must precede every DB mutation.  A later Manager notification cannot
 * bootstrap a client that was not already visible and same-inode here. */
static inline int magisk_auth_note_client_ready(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_client_receipt *receipt) {
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_PROFILE || !receipt ||
        receipt->sequence <= state->last_sequence ||
        receipt->requester_uid != state->target_uid ||
        receipt->requester_pid_start_digest !=
            state->target_pid_start_digest ||
        receipt->requester_mnt_ns_digest != state->target_mnt_ns_digest ||
        !receipt->alias_path_digest || !receipt->alias_visibility_receipt ||
        !receipt->proc_exe_receipt || !receipt->executable_receipt ||
        receipt->alias_dev != state->daemon_exe_dev ||
        receipt->alias_ino != state->daemon_exe_ino ||
        !receipt->same_inode_receipt)
        return magisk_auth_reject(state);
    state->last_sequence = receipt->sequence;
    state->client_ready = 1U;
    state->stage = MAGISK_AUTH_STAGE_CLIENT_READY;
    return 0;
}

static inline int magisk_auth_valid_db_snapshot(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_db_snapshot *snapshot) {
    uint64_t expected_path;
    if (!state || !snapshot) return 0;
    expected_path = magisk_auth_expected_db_path(state->profile.core_kind);
    return snapshot->sequence > state->last_sequence &&
           snapshot->session_digest != 0U &&
           snapshot->path_fnv64 == expected_path &&
           snapshot->identity_digest != 0U &&
           snapshot->generation_digest != 0U &&
           snapshot->logical_digest != 0U &&
           snapshot->sidecar_digest != 0U &&
           snapshot->schema_receipt != 0U &&
           snapshot->schema_fnv64 == MAGISK_AUTH_POLICY_SCHEMA_FNV64 &&
           snapshot->dev != 0U && snapshot->ino != 0U &&
           snapshot->mnt_ns_inode != 0U && snapshot->mount_id != 0U &&
           snapshot->context_digest != 0U &&
           snapshot->other_policy_rows_digest != 0U &&
           snapshot->db_version == MAGISK_AUTH_DB_VERSION &&
           snapshot->owner_uid == 0U && snapshot->owner_gid == 0U &&
           snapshot->mode == 0600U &&
           snapshot->target_policy_rows_count <= 1U &&
           magisk_auth_valid_policy_row(&snapshot->target_row,
                                        state->eval_uid) &&
           snapshot->target_policy_rows_count == snapshot->target_row.present;
}

static inline int magisk_auth_same_db_object(
    const struct magisk_auth_db_snapshot *baseline,
    const struct magisk_auth_db_snapshot *snapshot) {
    if (!baseline || !snapshot) return 0;
    return baseline->session_digest == snapshot->session_digest &&
           baseline->path_fnv64 == snapshot->path_fnv64 &&
           baseline->identity_digest == snapshot->identity_digest &&
           baseline->dev == snapshot->dev && baseline->ino == snapshot->ino &&
           baseline->mnt_ns_inode == snapshot->mnt_ns_inode &&
           baseline->mount_id == snapshot->mount_id &&
           baseline->context_digest == snapshot->context_digest &&
           baseline->db_version == snapshot->db_version &&
           baseline->schema_fnv64 == snapshot->schema_fnv64;
}

static inline int magisk_auth_valid_manager_operation(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_manager_operation_receipt *receipt,
    uint32_t expected_kind,
    const struct magisk_auth_db_snapshot *before,
    const struct magisk_auth_db_snapshot *after) {
    if (!state || !receipt || !before || !after) return 0;
    return receipt->sequence > state->last_sequence &&
           receipt->monotonic_ns != 0U && receipt->request_id != 0U &&
           receipt->actor_uid == state->manager_uid &&
           receipt->actor_gid == state->profile.manager_gid &&
           receipt->actor_pid == state->profile.manager_pid &&
           receipt->actor_starttime_ticks ==
               state->profile.manager_starttime_ticks &&
           receipt->actor_pid_start_digest ==
               state->profile.manager_pid_start_digest &&
           receipt->actor_mnt_ns_digest ==
               state->profile.manager_mnt_ns_digest &&
           receipt->actor_selinux_context_digest ==
               state->profile.manager_selinux_context_digest &&
           receipt->actor_atomic_identity_receipt ==
               state->profile.manager_atomic_identity_receipt &&
           receipt->actor_identity_record_digest ==
               state->profile.manager_identity_record_digest &&
           receipt->actor_package_lookup_receipt != 0U &&
           receipt->actor_package_fnv64 == MAGISK_AUTH_MANAGER_PACKAGE_FNV64 &&
           receipt->actor_apk_identity_digest ==
               state->profile.manager_apk_identity_digest &&
           magisk_auth_sha256_equal(&receipt->actor_cert_sha256,
                                    &state->profile.manager_cert_sha256) &&
           receipt->target_eval_uid == state->eval_uid &&
           receipt->operation_kind == expected_kind &&
           receipt->committed == 1U &&
           receipt->db_session_digest == before->session_digest &&
           receipt->db_session_digest == after->session_digest &&
           receipt->db_identity_digest == before->identity_digest &&
           receipt->db_identity_digest == after->identity_digest &&
           receipt->db_dev == before->dev && receipt->db_dev == after->dev &&
           receipt->db_ino == before->ino && receipt->db_ino == after->ino &&
           receipt->db_mnt_ns_inode == before->mnt_ns_inode &&
           receipt->db_mnt_ns_inode == after->mnt_ns_inode &&
           receipt->db_mount_id == before->mount_id &&
           receipt->db_mount_id == after->mount_id &&
           receipt->generation_before == before->generation_digest &&
           receipt->generation_after == after->generation_digest &&
           receipt->generation_before != receipt->generation_after &&
           receipt->transaction_receipt != 0U &&
           receipt->snapshot_query_receipt != 0U &&
           receipt->transaction_receipt != receipt->snapshot_query_receipt &&
           after->sequence > receipt->sequence;
}

static inline int magisk_auth_bind_db_baseline(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_db_snapshot *snapshot) {
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_CLIENT_READY ||
        state->client_ready != 1U || !magisk_auth_valid_db_snapshot(state,
                                                                    snapshot))
        return magisk_auth_reject(state);
    state->baseline = *snapshot;
    state->current = *snapshot;
    state->last_sequence = snapshot->sequence;
    state->db_baseline_ready = 1U;
    state->stage = MAGISK_AUTH_STAGE_DB_BASELINE;
    return 0;
}

static inline int magisk_auth_note_allow_row(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_manager_operation_receipt *operation,
    const struct magisk_auth_db_snapshot *snapshot) {
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_DB_BASELINE ||
        !magisk_auth_valid_db_snapshot(state, snapshot) ||
        !magisk_auth_same_db_object(&state->baseline, snapshot) ||
        !magisk_auth_valid_manager_operation(
            state, operation, MAGISK_AUTH_MANAGER_OPERATION_ALLOW,
            &state->baseline, snapshot) ||
        snapshot->generation_digest == state->baseline.generation_digest ||
        snapshot->logical_digest == state->baseline.logical_digest ||
        snapshot->other_policy_rows_count !=
            state->baseline.other_policy_rows_count ||
        snapshot->other_policy_rows_digest !=
            state->baseline.other_policy_rows_digest ||
        snapshot->target_policy_rows_count != 1U ||
        snapshot->target_row.present != 1U ||
        snapshot->target_row.policy != MAGISK_AUTH_POLICY_ALLOW ||
        snapshot->target_row.until != 0 ||
        snapshot->target_row.logging != state->desired_logging ||
        snapshot->target_row.notification != state->desired_notification)
        return magisk_auth_reject(state);
    state->allow_operation = *operation;
    state->current = *snapshot;
    state->last_sequence = snapshot->sequence;
    state->stage = MAGISK_AUTH_STAGE_ALLOW_ROW;
    return 0;
}

static inline int magisk_auth_note_cache_quiet(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_cache_quiet_receipt *receipt) {
    uint32_t next_stage;
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        !receipt ||
        (state->stage != MAGISK_AUTH_STAGE_ALLOW_ROW &&
         state->stage != MAGISK_AUTH_STAGE_NEGATIVE_ROW) ||
        receipt->start_sequence <= state->last_sequence ||
        receipt->end_sequence <= receipt->start_sequence ||
        receipt->end_monotonic_ns < receipt->start_monotonic_ns ||
        receipt->end_monotonic_ns - receipt->start_monotonic_ns <
            MAGISK_AUTH_CACHE_QUIET_NS ||
        receipt->daemon_pid_start_digest != state->daemon_pid_start_digest ||
        receipt->target_request_counter_before !=
            receipt->target_request_counter_after ||
        receipt->total_request_counter_after <
            receipt->total_request_counter_before ||
        !receipt->complete_request_log_digest ||
        receipt->request_log_complete != 1U ||
        receipt->unattributed_request_count != 0U)
        return magisk_auth_reject(state);
    next_stage = state->stage == MAGISK_AUTH_STAGE_ALLOW_ROW
                     ? MAGISK_AUTH_STAGE_ALLOW_QUIET
                     : MAGISK_AUTH_STAGE_NEGATIVE_QUIET;
    state->quiet_end_monotonic_ns = receipt->end_monotonic_ns;
    state->quiet_target_counter = receipt->target_request_counter_after;
    state->quiet_total_counter = receipt->total_request_counter_after;
    state->last_sequence = receipt->end_sequence;
    state->stage = next_stage;
    return 0;
}

static inline int magisk_auth_valid_probe_identity(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt) {
    return state && receipt && receipt->sequence > state->last_sequence &&
           receipt->monotonic_ns >= state->quiet_end_monotonic_ns &&
           receipt->request_id != 0U &&
           receipt->daemon_request_id == receipt->request_id &&
           receipt->request_id != state->allow_operation.request_id &&
           (state->negative_operation.request_id == 0U ||
            receipt->request_id != state->negative_operation.request_id) &&
           (state->allow_probe_request_id == 0U ||
            receipt->request_id != state->allow_probe_request_id) &&
           receipt->daemon_pid_start_digest == state->daemon_pid_start_digest &&
           receipt->app_parent_uid == state->target_uid &&
           receipt->su_client_uid == state->target_uid &&
           receipt->daemon_peer_uid == receipt->su_client_uid &&
           receipt->su_client_gid == state->target_uid &&
           receipt->daemon_peer_gid == receipt->su_client_gid &&
           receipt->evaluated_uid == state->eval_uid &&
           receipt->app_parent_pid == state->profile.target_pid &&
           receipt->app_parent_starttime_ticks ==
               state->profile.target_starttime_ticks &&
           receipt->app_parent_pid_start_digest ==
               state->target_pid_start_digest &&
           receipt->app_parent_mnt_ns_digest == state->target_mnt_ns_digest &&
           receipt->su_client_pid_start_digest != 0U &&
           receipt->su_client_pid > 0 &&
           receipt->su_client_pid != receipt->app_parent_pid &&
           receipt->su_client_pid != state->profile.daemon_pid &&
           receipt->su_client_pid != state->profile.manager_pid &&
           receipt->su_client_starttime_ticks != 0U &&
           receipt->su_client_pid_start_digest !=
               receipt->app_parent_pid_start_digest &&
           receipt->su_client_pid_start_digest !=
               state->profile.daemon_pid_start_digest &&
           receipt->su_client_pid_start_digest !=
               state->profile.manager_pid_start_digest &&
           receipt->daemon_peer_pid == receipt->su_client_pid &&
           receipt->daemon_peer_starttime_ticks ==
               receipt->su_client_starttime_ticks &&
           receipt->daemon_peer_pid_start_digest ==
               receipt->su_client_pid_start_digest &&
           receipt->parent_child_relationship_receipt != 0U &&
           receipt->daemon_peer_credential_receipt != 0U &&
           receipt->alias_dev == state->daemon_exe_dev &&
           receipt->alias_ino == state->daemon_exe_ino &&
           receipt->target_request_counter_before ==
               state->quiet_target_counter &&
           receipt->target_request_counter_after ==
               receipt->target_request_counter_before + UINT64_C(1) &&
           receipt->total_request_counter_before == state->quiet_total_counter &&
           receipt->total_request_counter_after ==
               receipt->total_request_counter_before + UINT64_C(1) &&
           receipt->daemon_request_event_digest != 0U &&
           (state->allow_probe_event_digest == 0U ||
            receipt->daemon_request_event_digest !=
                state->allow_probe_event_digest) &&
           receipt->outcome_digest != 0U;
}

static inline int magisk_auth_root_credentials_valid(
    const struct magisk_auth_probe_receipt *receipt) {
    return receipt && receipt->observed_ruid == 0 &&
           receipt->observed_euid == 0 && receipt->observed_suid == 0 &&
           receipt->observed_fsuid == 0 && receipt->observed_rgid == 0 &&
           receipt->observed_egid == 0 && receipt->observed_sgid == 0 &&
           receipt->observed_fsgid == 0;
}

static inline int magisk_auth_target_credentials_valid(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt) {
    return state && receipt && receipt->observed_ruid == state->target_uid &&
           receipt->observed_euid == state->target_uid &&
           receipt->observed_suid == state->target_uid &&
           receipt->observed_fsuid == state->target_uid &&
           receipt->observed_rgid == state->target_uid &&
           receipt->observed_egid == state->target_uid &&
           receipt->observed_sgid == state->target_uid &&
           receipt->observed_fsgid == state->target_uid;
}

static inline int magisk_auth_root_authority_valid(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt) {
    if (!state || !receipt) return 0;
    return receipt->root_child_pid_start_digest != 0U &&
           receipt->root_child_pid > 0 &&
           receipt->root_child_pid != receipt->app_parent_pid &&
           receipt->root_child_pid != receipt->su_client_pid &&
           receipt->root_child_pid != state->profile.daemon_pid &&
           receipt->root_child_starttime_ticks != 0U &&
           receipt->root_child_pid_start_digest !=
               receipt->app_parent_pid_start_digest &&
           receipt->root_child_pid_start_digest !=
               receipt->su_client_pid_start_digest &&
           receipt->root_child_pid_start_digest !=
               state->daemon_pid_start_digest &&
           receipt->root_child_identity_receipt != 0U &&
           receipt->root_child_parent_pid == state->profile.daemon_pid &&
           receipt->root_child_parent_starttime_ticks ==
               state->profile.daemon_starttime_ticks &&
           receipt->root_child_parent_pid_start_digest ==
               state->daemon_pid_start_digest &&
           receipt->root_child_spawn_request_id == receipt->request_id &&
           receipt->root_child_spawn_request_id == receipt->daemon_request_id &&
           receipt->root_child_spawn_event_digest != 0U &&
           receipt->root_child_exec_event_digest != 0U &&
           receipt->root_child_spawn_event_digest !=
               receipt->root_child_exec_event_digest &&
           receipt->root_child_atomic_record_digest != 0U &&
           receipt->credential_parse_receipt != 0U &&
           receipt->capability_parse_receipt != 0U &&
           receipt->capability_receipt_digest != 0U &&
           receipt->observed_selinux_context_digest ==
               state->profile.expected_root_selinux_context_digest &&
           receipt->selinux_context_receipt != 0U &&
           receipt->no_privilege_escalation_receipt == 0U &&
           magisk_auth_root_credentials_valid(receipt) &&
           receipt->cap_effective == MAGISK_AUTH_TAS305_FULL_CAP_MASK &&
           receipt->cap_permitted == MAGISK_AUTH_TAS305_FULL_CAP_MASK &&
           receipt->cap_bounding == MAGISK_AUTH_TAS305_FULL_CAP_MASK &&
           receipt->cap_inheritable ==
               state->profile.expected_root_cap_inheritable_mask &&
           receipt->cap_ambient ==
               state->profile.expected_root_cap_ambient_mask &&
           receipt->securebits == state->profile.expected_root_securebits &&
           receipt->no_new_privs ==
               state->profile.expected_root_no_new_privs;
}

static inline int magisk_auth_no_escalation_valid(
    const struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt) {
    if (!state || !receipt) return 0;
    return receipt->root_child_pid_start_digest == 0U &&
           receipt->root_child_pid == 0 &&
           receipt->root_child_starttime_ticks == 0U &&
           receipt->root_child_identity_receipt == 0U &&
           receipt->root_child_parent_pid == 0 &&
           receipt->root_child_parent_starttime_ticks == 0U &&
           receipt->root_child_parent_pid_start_digest == 0U &&
           receipt->root_child_spawn_request_id == 0U &&
           receipt->root_child_spawn_event_digest == 0U &&
           receipt->root_child_exec_event_digest == 0U &&
           receipt->root_child_atomic_record_digest == 0U &&
           receipt->credential_parse_receipt != 0U &&
           receipt->capability_parse_receipt != 0U &&
           receipt->capability_receipt_digest != 0U &&
           receipt->observed_selinux_context_digest ==
               state->profile.target_selinux_context_digest &&
           receipt->selinux_context_receipt != 0U &&
           receipt->no_privilege_escalation_receipt != 0U &&
           magisk_auth_target_credentials_valid(state, receipt) &&
           receipt->cap_inheritable ==
               state->profile.expected_target_cap_inheritable_mask &&
           receipt->cap_permitted ==
               state->profile.expected_target_cap_permitted_mask &&
           receipt->cap_effective ==
               state->profile.expected_target_cap_effective_mask &&
           receipt->cap_bounding ==
               state->profile.expected_target_cap_bounding_mask &&
           receipt->cap_ambient ==
               state->profile.expected_target_cap_ambient_mask &&
           receipt->securebits ==
               state->profile.expected_target_securebits &&
           receipt->no_new_privs ==
               state->profile.expected_target_no_new_privs;
}

static inline int magisk_auth_note_allow_probe(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt,
    const struct magisk_auth_db_snapshot *snapshot) {
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_ALLOW_QUIET ||
        !magisk_auth_valid_probe_identity(state, receipt) ||
        receipt->result_kind != MAGISK_AUTH_PROBE_ROOT_GRANTED ||
        receipt->wire_reply != 0 || receipt->command_exit_status != 0 ||
        receipt->child_spawned != 1U || receipt->access_denied_receipt != 0U ||
        !magisk_auth_root_authority_valid(state, receipt) ||
        !magisk_auth_valid_db_snapshot(state, snapshot) ||
        snapshot->sequence <= receipt->sequence ||
        !magisk_auth_same_db_object(&state->current, snapshot) ||
        snapshot->generation_digest != state->current.generation_digest ||
        snapshot->logical_digest != state->current.logical_digest ||
        snapshot->target_policy_rows_count != 1U ||
        snapshot->target_row.policy != MAGISK_AUTH_POLICY_ALLOW ||
        snapshot->target_row.until != 0 ||
        !magisk_auth_policy_rows_equal(&snapshot->target_row,
                                       &state->current.target_row))
        return magisk_auth_reject(state);
    state->current = *snapshot;
    state->allow_probe_request_id = receipt->request_id;
    state->allow_probe_event_digest = receipt->daemon_request_event_digest;
    state->last_sequence = snapshot->sequence;
    state->stage = MAGISK_AUTH_STAGE_ALLOW_PROBE;
    return 0;
}

static inline int magisk_auth_note_negative_row(
    struct magisk_v31_1_manager_auth_contract *state,
    uint32_t negative_kind,
    const struct magisk_auth_manager_operation_receipt *operation,
    const struct magisk_auth_db_snapshot *snapshot) {
    int valid_negative = 0;
    if (snapshot) {
        if (negative_kind == MAGISK_AUTH_NEGATIVE_MANAGER_DELETE)
            valid_negative = snapshot->target_policy_rows_count == 0U &&
                             snapshot->target_row.present == 0U;
        else if (negative_kind == MAGISK_AUTH_NEGATIVE_EXPLICIT_DENY)
            valid_negative = snapshot->target_policy_rows_count == 1U &&
                             snapshot->target_row.present == 1U &&
                             snapshot->target_row.policy ==
                                 MAGISK_AUTH_POLICY_DENY &&
                             snapshot->target_row.until == 0;
    }
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_ALLOW_PROBE ||
        !valid_negative ||
        !magisk_auth_valid_db_snapshot(state, snapshot) ||
        !magisk_auth_same_db_object(&state->current, snapshot) ||
        !magisk_auth_valid_manager_operation(
            state, operation,
            negative_kind == MAGISK_AUTH_NEGATIVE_MANAGER_DELETE
                ? MAGISK_AUTH_MANAGER_OPERATION_DELETE
                : MAGISK_AUTH_MANAGER_OPERATION_EXPLICIT_DENY,
            &state->current, snapshot) ||
        operation->request_id == state->allow_operation.request_id ||
        operation->request_id == state->allow_probe_request_id ||
        operation->transaction_receipt ==
            state->allow_operation.transaction_receipt ||
        snapshot->generation_digest == state->current.generation_digest ||
        snapshot->logical_digest == state->current.logical_digest ||
        snapshot->other_policy_rows_count !=
            state->baseline.other_policy_rows_count ||
        snapshot->other_policy_rows_digest !=
            state->baseline.other_policy_rows_digest)
        return magisk_auth_reject(state);
    state->negative_kind = negative_kind;
    state->negative_operation = *operation;
    state->current = *snapshot;
    state->last_sequence = snapshot->sequence;
    state->stage = MAGISK_AUTH_STAGE_NEGATIVE_ROW;
    return 0;
}

static inline int magisk_auth_note_denied_probe(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_probe_receipt *receipt,
    const struct magisk_auth_db_snapshot *snapshot) {
    int valid_row = 0;
    if (snapshot) {
        if (state && state->negative_kind ==
                         MAGISK_AUTH_NEGATIVE_MANAGER_DELETE)
            valid_row = snapshot->target_policy_rows_count == 0U &&
                        snapshot->target_row.present == 0U;
        else if (state && state->negative_kind ==
                              MAGISK_AUTH_NEGATIVE_EXPLICIT_DENY)
            valid_row = snapshot->target_policy_rows_count == 1U &&
                        snapshot->target_row.present == 1U &&
                        snapshot->target_row.policy == MAGISK_AUTH_POLICY_DENY &&
                        snapshot->target_row.until == 0;
    }
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_NEGATIVE_QUIET || !valid_row ||
        !magisk_auth_valid_probe_identity(state, receipt) ||
        receipt->result_kind != MAGISK_AUTH_PROBE_ACCESS_DENIED ||
        receipt->wire_reply != MAGISK_AUTH_POLICY_DENY ||
        receipt->command_exit_status == 0 ||
        receipt->child_spawned != 0U || receipt->access_denied_receipt != 1U ||
        !magisk_auth_no_escalation_valid(state, receipt) ||
        !magisk_auth_valid_db_snapshot(state, snapshot) ||
        snapshot->sequence <= receipt->sequence ||
        !magisk_auth_same_db_object(&state->current, snapshot) ||
        snapshot->generation_digest != state->current.generation_digest ||
        snapshot->logical_digest != state->current.logical_digest ||
        !magisk_auth_policy_rows_equal(&snapshot->target_row,
                                       &state->current.target_row))
        return magisk_auth_reject(state);
    state->current = *snapshot;
    state->negative_probe_request_id = receipt->request_id;
    state->negative_probe_event_digest = receipt->daemon_request_event_digest;
    state->last_sequence = snapshot->sequence;
    state->stage = MAGISK_AUTH_STAGE_NEGATIVE_PROBE;
    return 0;
}

static inline int magisk_auth_note_rollback(
    struct magisk_v31_1_manager_auth_contract *state,
    const struct magisk_auth_rollback_receipt *receipt,
    const struct magisk_auth_db_snapshot *snapshot) {
    if (!state || state->magic != MAGISK_AUTH_MAGIC || state->parked ||
        state->stage != MAGISK_AUTH_STAGE_NEGATIVE_PROBE ||
        !receipt || !magisk_auth_valid_db_snapshot(state, snapshot) ||
        !magisk_auth_valid_manager_operation(
            state, &receipt->operation,
            MAGISK_AUTH_MANAGER_OPERATION_ROLLBACK, &state->current,
            snapshot) ||
        receipt->operation.request_id == state->allow_operation.request_id ||
        receipt->operation.request_id == state->allow_probe_request_id ||
        receipt->operation.request_id == state->negative_operation.request_id ||
        receipt->operation.request_id == state->negative_probe_request_id ||
        receipt->operation.transaction_receipt ==
            state->allow_operation.transaction_receipt ||
        receipt->operation.transaction_receipt ==
            state->negative_operation.transaction_receipt ||
        !receipt->action_receipt || !receipt->residue_scan_receipt ||
        !receipt->logical_readback_receipt ||
        !receipt->sidecar_readback_receipt ||
        !receipt->target_row_readback_receipt ||
        !receipt->other_rows_readback_receipt ||
        receipt->residue_count != 0U ||
        !magisk_auth_same_db_object(&state->baseline, snapshot) ||
        snapshot->generation_digest == state->current.generation_digest ||
        snapshot->logical_digest != state->baseline.logical_digest ||
        snapshot->sidecar_digest != state->baseline.sidecar_digest ||
        snapshot->other_policy_rows_count !=
            state->baseline.other_policy_rows_count ||
        snapshot->other_policy_rows_digest !=
            state->baseline.other_policy_rows_digest ||
        !magisk_auth_policy_rows_equal(&snapshot->target_row,
                                       &state->baseline.target_row))
        return magisk_auth_reject(state);
    state->rollback_operation = receipt->operation;
    state->rollback_receipt = receipt->action_receipt;
    state->rollback_residue_count = receipt->residue_count;
    state->current = *snapshot;
    state->last_sequence = snapshot->sequence;
    state->stage = MAGISK_AUTH_STAGE_ROLLBACK;
    return 0;
}

static inline int magisk_auth_negative_receipt_complete(
    const struct magisk_v31_1_manager_auth_contract *state) {
    return state && state->magic == MAGISK_AUTH_MAGIC && !state->parked &&
           state->stage >= MAGISK_AUTH_STAGE_NEGATIVE_PROBE &&
           (state->negative_kind == MAGISK_AUTH_NEGATIVE_MANAGER_DELETE ||
            state->negative_kind == MAGISK_AUTH_NEGATIVE_EXPLICIT_DENY);
}

/* The official Manager UI revokes by DELETE, not by writing policy=DENY.
 * Therefore the final Manager contract intentionally rejects a run whose
 * only negative proof is an explicit DENY row. */
static inline int magisk_auth_contract_ready(
    const struct magisk_v31_1_manager_auth_contract *state) {
    return state && state->magic == MAGISK_AUTH_MAGIC && !state->parked &&
           state->stage == MAGISK_AUTH_STAGE_ROLLBACK &&
           state->negative_kind == MAGISK_AUTH_NEGATIVE_MANAGER_DELETE &&
           state->manager_identity_ready == 1U && state->client_ready == 1U &&
           state->db_baseline_ready == 1U && state->rollback_receipt != 0U &&
           state->allow_operation.operation_kind ==
               MAGISK_AUTH_MANAGER_OPERATION_ALLOW &&
           state->negative_operation.operation_kind ==
               MAGISK_AUTH_MANAGER_OPERATION_DELETE &&
           state->rollback_operation.operation_kind ==
               MAGISK_AUTH_MANAGER_OPERATION_ROLLBACK &&
           state->allow_operation.transaction_receipt != 0U &&
           state->negative_operation.transaction_receipt != 0U &&
           state->rollback_operation.transaction_receipt != 0U &&
           state->allow_operation.transaction_receipt !=
               state->negative_operation.transaction_receipt &&
           state->rollback_operation.transaction_receipt !=
               state->allow_operation.transaction_receipt &&
           state->rollback_operation.transaction_receipt !=
               state->negative_operation.transaction_receipt &&
           state->allow_probe_request_id != 0U &&
           state->negative_probe_request_id != 0U &&
           state->allow_probe_event_digest != 0U &&
           state->negative_probe_event_digest != 0U &&
           state->allow_operation.request_id !=
               state->negative_operation.request_id &&
           state->allow_probe_request_id !=
               state->negative_probe_request_id &&
           state->rollback_operation.request_id !=
               state->allow_operation.request_id &&
           state->rollback_operation.request_id !=
               state->negative_operation.request_id &&
           state->rollback_operation.request_id !=
               state->allow_probe_request_id &&
           state->rollback_operation.request_id !=
               state->negative_probe_request_id &&
           state->rollback_residue_count == 0U &&
           state->current.logical_digest == state->baseline.logical_digest &&
           state->current.sidecar_digest == state->baseline.sidecar_digest;
}

#endif
