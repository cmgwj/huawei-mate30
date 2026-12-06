#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_BIND_CONTRACT_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE3_BIND_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

/* This header is a pure offline state contract.  It contains no syscall,
 * pathname mutation, broker, mount, daemon, or device implementation. */
#ifndef AVC_BOOTSTRAP_V8_PHASE3_BIND_LIVE_PROFILE
#define AVC_BOOTSTRAP_V8_PHASE3_BIND_LIVE_PROFILE 0
#endif

#define AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC UINT32_C(0x56385033)
#define AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT 3U
#define AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT 7U
#define AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT 13U
#define AVC_BOOTSTRAP_V8_PHASE3_FULL_PLAN_MASK \
    ((UINT32_C(1) << AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT) - UINT32_C(1))
#define AVC_BOOTSTRAP_V8_PHASE3_FULL_OBJECT_MASK \
    ((UINT32_C(1) << AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT) - UINT32_C(1))
#define AVC_BOOTSTRAP_V8_PHASE3_FULL_KEY_MASK \
    ((UINT32_C(1) << AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT) - UINT32_C(1))

enum avc_bootstrap_v8_phase3_dynamic_key_kind {
    AVC_BOOTSTRAP_V8_PHASE3_KEY_CAP_SYS_ADMIN = 1,
    AVC_BOOTSTRAP_V8_PHASE3_KEY_TARGET_MOUNTON = 2,
    AVC_BOOTSTRAP_V8_PHASE3_KEY_FILESYSTEM_UNMOUNT = 3,
};

enum avc_bootstrap_v8_phase3_object_kind {
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_WORKSPACE = 0,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DOT_MAGISK = 1,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DEVICE = 2,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_CORE = 3,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SU = 4,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET = 5,
    AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB = 6,
};

enum avc_bootstrap_v8_phase3_baseline_kind {
    AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT = 1,
    AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_OWNED = 2,
    AVC_BOOTSTRAP_V8_PHASE3_BASELINE_FOREIGN = 3,
    AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED = 4,
};

enum avc_bootstrap_v8_phase3_plan_kind {
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_CAP_SYS_ADMIN = 1,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_TARGET_MOUNTON = 2,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_FILESYSTEM_UNMOUNT = 3,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_WORKSPACE = 4,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_DOT_MAGISK = 5,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_DEVICE = 6,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_CORE = 7,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_SU = 8,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_BIND = 9,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_DB_OBJECT = 10,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_DB_POLICY = 11,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_SOCKET = 12,
    AVC_BOOTSTRAP_V8_PHASE3_PLAN_DAEMON = 13,
};

struct avc_bootstrap_v8_phase3_dynamic_key {
    uint32_t semantic;
    uint32_t ssid;
    uint32_t tsid;
    uint16_t tclass;
    uint16_t reserved;
    uint32_t permission;
    uint32_t original_allowed;
    uint64_t receipt_digest;
};

struct avc_bootstrap_v8_phase3_object_baseline {
    uint32_t kind;
    uint32_t reserved;
    uint64_t identity_digest;
    uint64_t authority_digest;
    uint64_t live_identity_digest;
};

struct avc_bootstrap_v8_phase3_bind_contract {
    uint32_t magic;
    uint32_t parked;

    uint64_t source_mount_id;
    uint64_t target_mount_id;
    uint64_t alias_mount_id;
    uint64_t source_path_digest;
    uint64_t target_path_digest;
    uint64_t workspace_identity_digest;
    uint64_t alias_core_path_digest;
    uint64_t core_dev;
    uint64_t core_ino;
    uint64_t namespace_visibility_digest;
    uint64_t namespace_owner_digest;
    uint64_t target_baseline_digest;
    uint32_t fresh_mount_receipt;
    uint32_t source_tmpfs;
    uint32_t source_noexec;
    uint32_t source_mode;
    uint32_t target_unmounted;

    struct avc_bootstrap_v8_phase3_dynamic_key
        keys[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];
    struct avc_bootstrap_v8_phase3_object_baseline
        objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT];
    uint32_t key_bound_mask;
    uint32_t key_live_mask;
    uint32_t key_restore_mask;
    uint32_t object_bound_mask;
    uint32_t object_authority_mask;
    uint32_t object_live_mask;
    uint32_t object_restore_mask;
    uint64_t key_live_generation[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];
    uint64_t key_live_receipt[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];
    uint64_t key_restore_generation[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];
    uint64_t key_restore_receipt[AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT];

    uint64_t db_path_digest;
    uint64_t db_session_digest;
    uint64_t db_parent_identity_digest;
    uint64_t db_content_digest;
    uint64_t db_owner_group_digest;
    uint64_t db_context_digest;
    uint64_t db_size;
    uint64_t db_dev;
    uint64_t db_ino;
    uint64_t db_mnt_ns_inode;
    uint64_t db_mount_id;
    uint64_t db_generation_digest;
    uint64_t db_policy_baseline_digest;
    uint64_t db_absence_digest;
    uint64_t db_live_identity_digest;
    uint32_t db_mode;
    uint32_t db_object_baseline_receipt;
    uint32_t db_object_restore_receipt;
    uint32_t db_policy_restore_receipt;
    uint32_t bind_restore_receipt;
    uint32_t daemon_restore_receipt;
    uint64_t daemon_pid_start_digest;
    uint64_t requester_pid_start_digest;
    uint64_t requester_uid_digest;
    uint64_t object_restore_receipt[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB];

    uint32_t recovery_plan_count;
    uint32_t plan_ack_mask;
    uint32_t applied_mask;
    uint32_t verified_mask;
    uint32_t restored_mask;
    uint32_t applied_count;
    uint32_t restored_count;
    uint32_t plan_kinds[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];
    uint32_t applied_order[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT];

    uint32_t bind_identity_receipt;
    uint32_t namespace_visibility_receipt;
    uint32_t proc_exe_alias_receipt;
    uint32_t same_inode_receipt;
    uint32_t daemon_receipt;
    uint32_t db_object_receipt;
    uint32_t db_policy_receipt;
    uint32_t manager_receipt;
    uint32_t manager_allow_receipt;
    uint32_t manager_deny_receipt;
    uint32_t cleanup_complete;
};

static inline int avc_bootstrap_v8_phase3_next_restore(
    const struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint32_t *position_out);

static inline uint32_t avc_bootstrap_v8_phase3_expected_plan(
    uint32_t position) {
    static const uint32_t kinds[AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT] = {
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_CAP_SYS_ADMIN,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_TARGET_MOUNTON,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_FILESYSTEM_UNMOUNT,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_WORKSPACE,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_DOT_MAGISK,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_DEVICE,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_CORE,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_SU,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_BIND,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_DB_OBJECT,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_DB_POLICY,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_SOCKET,
        AVC_BOOTSTRAP_V8_PHASE3_PLAN_DAEMON,
    };
    return position < AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT
               ? kinds[position]
               : 0U;
}

static inline int avc_bootstrap_v8_phase3_live_authorized(void) {
    return AVC_BOOTSTRAP_V8_PHASE3_BIND_LIVE_PROFILE == 1;
}

static inline void avc_bootstrap_v8_phase3_contract_init(
    struct avc_bootstrap_v8_phase3_bind_contract *state) {
    if (!state) return;
    *state = (struct avc_bootstrap_v8_phase3_bind_contract){
        .magic = AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC,
    };
}

/* Bind the already-mounted source tmpfs and the untouched target mountpoint.
 * A same-ID receipt is rejected because it cannot prove an unmounted target.
 * `source_noexec` must be zero; a bind clone preserves the source mount flags. */
static inline int avc_bootstrap_v8_phase3_bind_fresh_mount_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t source_mount_id, uint64_t target_mount_id,
    uint64_t source_path_digest, uint64_t target_path_digest,
    uint64_t namespace_owner_digest, uint64_t target_baseline_digest,
    uint32_t source_tmpfs, uint32_t source_noexec, uint32_t source_mode,
    uint32_t target_unmounted) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->fresh_mount_receipt || !source_mount_id ||
        state->cleanup_complete ||
        !target_mount_id || source_mount_id == target_mount_id ||
        !source_path_digest || !target_path_digest ||
        source_path_digest == target_path_digest ||
        !namespace_owner_digest || !target_baseline_digest ||
        source_tmpfs != 1U || source_noexec != 0U || source_mode != 0755U ||
        target_unmounted != 1U)
        return -1;
    state->source_mount_id = source_mount_id;
    state->target_mount_id = target_mount_id;
    state->source_path_digest = source_path_digest;
    state->target_path_digest = target_path_digest;
    state->namespace_owner_digest = namespace_owner_digest;
    state->target_baseline_digest = target_baseline_digest;
    state->source_tmpfs = source_tmpfs;
    state->source_noexec = source_noexec;
    state->source_mode = source_mode;
    state->target_unmounted = target_unmounted;
    state->fresh_mount_receipt = 1U;
    return 0;
}

/* Exact runtime SIDs and allowed bits are deliberately inputs.  The offline
 * contract does not freeze the historical tmpfs SID into the /dev design. */
static inline int avc_bootstrap_v8_phase3_bind_dynamic_key(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint32_t semantic, uint32_t ssid, uint32_t tsid, uint16_t tclass,
    uint32_t permission, uint32_t original_allowed,
    uint64_t receipt_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || !state->fresh_mount_receipt ||
        state->cleanup_complete ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT ||
        semantic != index + 1U || !ssid || !tsid || !tclass || !permission ||
        (permission & (permission - 1U)) != 0U ||
        (original_allowed & permission) != 0U || !receipt_digest ||
        (state->key_bound_mask & (1U << index)) != 0U)
        return -1;
    for (uint32_t prior = 0U; prior < index; ++prior) {
        const struct avc_bootstrap_v8_phase3_dynamic_key *key =
            &state->keys[prior];
        if (key->ssid == ssid && key->tsid == tsid &&
            key->tclass == tclass)
            return -1;
    }
    state->keys[index] = (struct avc_bootstrap_v8_phase3_dynamic_key){
        .semantic = semantic,
        .ssid = ssid,
        .tsid = tsid,
        .tclass = tclass,
        .permission = permission,
        .original_allowed = original_allowed,
        .receipt_digest = receipt_digest,
    };
    state->key_bound_mask |= 1U << index;
    return 0;
}

/* A dynamic AVC key cannot be accepted merely because its write returned.
 * The live adapter must publish an exact post-write allowed-mask readback,
 * the current cache generation, and a receipt digest that binds both. */
static inline int avc_bootstrap_v8_phase3_note_dynamic_key_live(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint32_t observed_allowed, uint64_t generation_digest,
    uint64_t receipt_digest) {
    const struct avc_bootstrap_v8_phase3_dynamic_key *key;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT ||
        (state->applied_mask & (1U << index)) == 0U ||
        (state->verified_mask & (1U << index)) != 0U ||
        (state->key_live_mask & (1U << index)) != 0U ||
        !generation_digest || !receipt_digest)
        return -1;
    key = &state->keys[index];
    if (observed_allowed != (key->original_allowed | key->permission))
        return -1;
    state->key_live_generation[index] = generation_digest;
    state->key_live_receipt[index] = receipt_digest;
    state->key_live_mask |= 1U << index;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_bind_object_baseline(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint32_t baseline_kind, uint64_t identity_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || !state->fresh_mount_receipt ||
        state->cleanup_complete ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT ||
        (state->object_bound_mask & (1U << index)) != 0U ||
        (baseline_kind != AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT &&
         baseline_kind != AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_OWNED &&
         baseline_kind !=
             AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED) ||
        (baseline_kind ==
                 AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED &&
         index != AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB) ||
        (baseline_kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT
             ? identity_digest != 0U
             : identity_digest == 0U))
        return -1;
    state->objects[index].kind = baseline_kind;
    state->objects[index].identity_digest = identity_digest;
    state->object_bound_mask |= 1U << index;
    return 0;
}

/* The redirected DB is outside the bound /dev workspace.  It therefore has
 * an independent immutable baseline.  An exact-borrowed DB is never treated
 * as transaction-owned garbage; an absent baseline carries its own absence
 * receipt and can only be removed later by an exact DB-object recovery plan. */
static inline int avc_bootstrap_v8_phase3_bind_db_object_baseline(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t path_digest, uint64_t session_digest,
    uint64_t parent_identity_digest, uint64_t content_digest,
    uint64_t owner_group_digest, uint32_t mode, uint64_t context_digest,
    uint64_t size, uint64_t dev, uint64_t ino, uint64_t mnt_ns_inode,
    uint64_t mount_id, uint64_t generation_digest,
    uint64_t policy_baseline_digest, uint64_t absence_digest) {
    uint32_t kind;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        state->db_object_baseline_receipt ||
        (state->object_bound_mask &
         (1U << AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB)) == 0U ||
        !path_digest || !session_digest || !parent_identity_digest ||
        !policy_baseline_digest ||
        !mnt_ns_inode || !mount_id)
        return -1;
    kind = state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB].kind;
    if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED) {
        if (!content_digest || !owner_group_digest || mode != 0600U ||
            !context_digest || !size || !dev || !ino ||
            !generation_digest || absence_digest)
            return -1;
    } else if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT) {
        if (content_digest || owner_group_digest || mode || context_digest ||
            size || dev || ino || generation_digest || !absence_digest)
            return -1;
    } else {
        return -1;
    }
    state->db_path_digest = path_digest;
    state->db_session_digest = session_digest;
    state->db_parent_identity_digest = parent_identity_digest;
    state->db_content_digest = content_digest;
    state->db_owner_group_digest = owner_group_digest;
    state->db_mode = mode;
    state->db_context_digest = context_digest;
    state->db_size = size;
    state->db_dev = dev;
    state->db_ino = ino;
    state->db_mnt_ns_inode = mnt_ns_inode;
    state->db_mount_id = mount_id;
    state->db_generation_digest = generation_digest;
    state->db_policy_baseline_digest = policy_baseline_digest;
    state->db_absence_digest = absence_digest;
    state->db_object_baseline_receipt = 1U;
    return 0;
}

/* The digest binds the reviewed denial/key/permission list for one object.
 * It is intentionally opaque here because the current /dev transitions and
 * runtime SIDs are not yet known. */
static inline int avc_bootstrap_v8_phase3_note_object_authority(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint64_t authority_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || index >= AVC_BOOTSTRAP_V8_PHASE3_OBJECT_COUNT ||
        state->cleanup_complete ||
        (state->object_bound_mask & (1U << index)) == 0U ||
        (state->object_authority_mask & (1U << index)) != 0U ||
        !authority_digest)
        return -1;
    state->objects[index].authority_digest = authority_digest;
    state->object_authority_mask |= 1U << index;
    return 0;
}

/* Workspace objects 0..4 and the socket object are verified only after the
 * corresponding plan is applied.  An absent baseline becomes transaction
 * owned; an exact-owned baseline must retain the same identity. */
static inline int avc_bootstrap_v8_phase3_note_object_live_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint64_t live_identity_digest) {
    uint32_t position;
    uint32_t kind;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete || !live_identity_digest ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB ||
        (state->object_live_mask & (1U << index)) != 0U)
        return -1;
    position = index < AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET
                   ? 3U + index
                   : 11U;
    if ((state->applied_mask & (1U << position)) == 0U) return -1;
    if (index == AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET &&
        (state->applied_mask & (1U << 12U)) == 0U)
        return -1;
    kind = state->objects[index].kind;
    if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_OWNED &&
        live_identity_digest != state->objects[index].identity_digest)
        return -1;
    if (kind != AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT &&
        kind != AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_OWNED)
        return -1;
    state->objects[index].live_identity_digest = live_identity_digest;
    state->object_live_mask |= 1U << index;
    return 0;
}

/* Recovery records are release-published in exact cleanup order before any
 * mutation may be applied.  A crash while publishing leaves only no-op plans. */
static inline int avc_bootstrap_v8_phase3_publish_recovery_plan(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t position,
    uint32_t kind) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || position != state->recovery_plan_count ||
        state->cleanup_complete ||
        position >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        kind != avc_bootstrap_v8_phase3_expected_plan(position) ||
        state->fresh_mount_receipt != 1U ||
        state->key_bound_mask != AVC_BOOTSTRAP_V8_PHASE3_FULL_KEY_MASK ||
        state->object_bound_mask != AVC_BOOTSTRAP_V8_PHASE3_FULL_OBJECT_MASK ||
        state->object_authority_mask !=
            AVC_BOOTSTRAP_V8_PHASE3_FULL_OBJECT_MASK ||
        state->db_object_baseline_receipt != 1U)
        return -1;
    state->plan_kinds[position] = kind;
    state->recovery_plan_count = position + 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_ack_recovery_plan(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t position) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || position >= state->recovery_plan_count ||
        state->cleanup_complete ||
        state->plan_kinds[position] !=
            avc_bootstrap_v8_phase3_expected_plan(position) ||
        (state->plan_ack_mask & (1U << position)) != 0U)
        return -1;
    state->plan_ack_mask |= 1U << position;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_plan_prerequisites_met(
    const struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint32_t position) {
    const uint32_t dynamic_mask = UINT32_C(0x00000007);
    const uint32_t workspace_mask = UINT32_C(0x000000f8);
    if (!state || state->plan_ack_mask != AVC_BOOTSTRAP_V8_PHASE3_FULL_PLAN_MASK)
        return 0;
    if (position < 3U) return position == 0U ||
        (state->verified_mask & ((1U << position) - 1U)) ==
            ((1U << position) - 1U);
    if (position >= 3U && position <= 7U)
        return (state->verified_mask & dynamic_mask) == dynamic_mask &&
               (position == 3U ||
                (state->verified_mask & (1U << (position - 1U))) != 0U);
    if (position == 8U)
        return (state->verified_mask & (dynamic_mask | workspace_mask)) ==
               (dynamic_mask | workspace_mask);
    if (position == 9U)
        return (state->verified_mask & (1U << 8U)) != 0U;
    if (position == 11U)
        return (state->verified_mask & (1U << 8U)) != 0U &&
               (state->verified_mask & (1U << 9U)) != 0U &&
               state->namespace_visibility_receipt == 1U;
    if (position == 12U)
        return (state->applied_mask & (1U << 11U)) != 0U &&
               (state->verified_mask & (1U << 9U)) != 0U;
    if (position == 10U)
        return (state->verified_mask & (1U << 12U)) != 0U &&
               (state->verified_mask & (1U << 9U)) != 0U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_mark_applied(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t position) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || position >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        state->cleanup_complete ||
        state->recovery_plan_count != AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        !avc_bootstrap_v8_phase3_plan_prerequisites_met(state, position) ||
        state->applied_count >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        (state->applied_mask & (1U << position)) != 0U)
        return -1;
    state->applied_order[state->applied_count] = position;
    state->applied_count += 1U;
    state->applied_mask |= 1U << position;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_mark_verified(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t position) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || position >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        state->cleanup_complete ||
        (state->applied_mask & (1U << position)) == 0U ||
        (state->verified_mask & (1U << position)) != 0U)
        return -1;
    if (position < AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT &&
        (state->key_live_mask & (1U << position)) == 0U)
        return -1;
    if (position == 8U && state->bind_identity_receipt != 1U) return -1;
    if (position >= 3U && position <= 7U &&
        (state->object_live_mask & (1U << (position - 3U))) == 0U)
        return -1;
    if (position == 9U && state->db_object_receipt != 1U) return -1;
    if (position == 11U &&
        (state->namespace_visibility_receipt != 1U ||
         state->daemon_receipt != 1U ||
         (state->object_live_mask &
          (1U << AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET)) == 0U))
        return -1;
    if (position == 12U &&
        (state->daemon_receipt != 1U ||
         state->proc_exe_alias_receipt != 1U ||
         state->same_inode_receipt != 1U))
        return -1;
    if (position == 10U && state->db_policy_receipt != 1U) return -1;
    state->verified_mask |= 1U << position;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_bind_identity(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t source_mount_id, uint64_t alias_mount_id,
    uint64_t source_path_digest, uint64_t target_path_digest,
    uint64_t source_workspace_identity_digest,
    uint64_t alias_workspace_identity_digest,
    uint64_t source_core_dev, uint64_t source_core_ino,
    uint64_t alias_core_dev, uint64_t alias_core_ino,
    uint64_t alias_core_path_digest,
    uint64_t target_baseline_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || !source_mount_id || !alias_mount_id ||
        state->cleanup_complete ||
        source_mount_id != state->source_mount_id ||
        alias_mount_id == source_mount_id ||
        alias_mount_id == state->target_mount_id ||
        source_path_digest != state->source_path_digest ||
        target_path_digest != state->target_path_digest ||
        !source_workspace_identity_digest ||
        source_workspace_identity_digest != alias_workspace_identity_digest ||
        !source_core_dev || !source_core_ino ||
        source_core_dev != alias_core_dev ||
        source_core_ino != alias_core_ino || !alias_core_path_digest ||
        target_baseline_digest != state->target_baseline_digest ||
        (state->applied_mask & (1U << 8U)) == 0U ||
        state->bind_identity_receipt)
        return -1;
    state->alias_mount_id = alias_mount_id;
    state->workspace_identity_digest = source_workspace_identity_digest;
    state->core_dev = source_core_dev;
    state->core_ino = source_core_ino;
    state->alias_core_path_digest = alias_core_path_digest;
    state->bind_identity_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_namespace_visibility(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t owner_digest, uint64_t owner_alias_mount_id,
    uint64_t init_pid_start_digest, uint64_t init_mnt_ns_inode,
    uint64_t init_mountinfo_alias_digest,
    uint64_t init_workspace_identity_digest,
    uint64_t manager_pid_start_digest, uint64_t manager_mnt_ns_inode,
    uint64_t manager_mountinfo_alias_digest,
    uint64_t manager_workspace_identity_digest,
    uint64_t requester_pid_start_digest, uint64_t requester_mnt_ns_inode,
    uint64_t requester_mountinfo_alias_digest,
    uint64_t requester_workspace_identity_digest,
    uint64_t target_path_digest, uint64_t visibility_receipt_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->bind_identity_receipt != 1U ||
        state->cleanup_complete ||
        owner_digest != state->namespace_owner_digest ||
        owner_alias_mount_id != state->alias_mount_id ||
        !init_pid_start_digest || !init_mnt_ns_inode ||
        !init_mountinfo_alias_digest ||
        init_workspace_identity_digest != state->workspace_identity_digest ||
        !manager_pid_start_digest || !manager_mnt_ns_inode ||
        !manager_mountinfo_alias_digest ||
        manager_workspace_identity_digest !=
            state->workspace_identity_digest ||
        !requester_pid_start_digest || !requester_mnt_ns_inode ||
        !requester_mountinfo_alias_digest ||
        requester_workspace_identity_digest !=
            state->workspace_identity_digest ||
        target_path_digest != state->target_path_digest ||
        !visibility_receipt_digest ||
        state->namespace_visibility_receipt)
        return -1;
    state->namespace_visibility_digest = visibility_receipt_digest;
    state->requester_pid_start_digest = requester_pid_start_digest;
    state->namespace_visibility_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_alias_same_inode(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t daemon_pid_start_digest,
    uint64_t daemon_dev, uint64_t daemon_ino,
    uint64_t client_dev, uint64_t client_ino,
    uint64_t proc_exe_path_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->namespace_visibility_receipt != 1U ||
        state->cleanup_complete ||
        (state->applied_mask & (1U << 12U)) == 0U ||
        !daemon_pid_start_digest ||
        !daemon_dev || !daemon_ino || daemon_dev != client_dev ||
        daemon_ino != client_ino || !proc_exe_path_digest ||
        daemon_dev != state->core_dev || daemon_ino != state->core_ino ||
        proc_exe_path_digest != state->alias_core_path_digest ||
        state->proc_exe_alias_receipt || state->same_inode_receipt)
        return -1;
    state->proc_exe_alias_receipt = 1U;
    state->same_inode_receipt = 1U;
    state->daemon_pid_start_digest = daemon_pid_start_digest;
    return 0;
}

/* After the DB-object plan is applied, a borrowed object must still match
 * every immutable preflight field.  An absent baseline may become a new
 * exact-owned object, whose full identity is retained for reverse cleanup. */
static inline int avc_bootstrap_v8_phase3_note_db_object_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t identity_digest, uint64_t content_digest,
    uint64_t owner_group_digest, uint32_t mode, uint64_t context_digest,
    uint64_t size, uint64_t dev, uint64_t ino, uint64_t mnt_ns_inode,
    uint64_t mount_id, uint64_t generation_digest) {
    uint32_t kind;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete || !identity_digest ||
        !content_digest || !owner_group_digest || mode != 0600U ||
        !context_digest || !size || !dev || !ino || !mnt_ns_inode ||
        !mount_id || !generation_digest || state->db_object_receipt ||
        (state->applied_mask & (1U << 9U)) == 0U)
        return -1;
    kind = state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB].kind;
    if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED) {
        if (identity_digest !=
                state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB]
                    .identity_digest ||
            content_digest != state->db_content_digest ||
            owner_group_digest != state->db_owner_group_digest ||
            mode != state->db_mode ||
            context_digest != state->db_context_digest ||
            size != state->db_size || dev != state->db_dev ||
            ino != state->db_ino ||
            mnt_ns_inode != state->db_mnt_ns_inode ||
            mount_id != state->db_mount_id ||
            generation_digest != state->db_generation_digest)
            return -1;
    } else if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT) {
        if (mnt_ns_inode != state->db_mnt_ns_inode ||
            mount_id != state->db_mount_id)
            return -1;
    } else {
        return -1;
    }
    state->db_live_identity_digest = identity_digest;
    state->db_object_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_daemon_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t pid_start_digest, uint64_t socket_identity_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || !pid_start_digest || !socket_identity_digest ||
        state->cleanup_complete ||
        (state->applied_mask & (1U << 11U)) == 0U ||
        (state->applied_mask & (1U << 12U)) == 0U ||
        state->proc_exe_alias_receipt != 1U ||
        state->same_inode_receipt != 1U ||
        pid_start_digest != state->daemon_pid_start_digest ||
        state->db_object_receipt != 1U ||
        socket_identity_digest !=
            state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET]
                .live_identity_digest ||
        state->daemon_receipt)
        return -1;
    state->daemon_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_db_policy_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t db_identity_digest, uint64_t policy_row_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || !db_identity_digest || !policy_row_digest ||
        state->cleanup_complete ||
        (state->applied_mask & (1U << 10U)) == 0U ||
        db_identity_digest != state->db_live_identity_digest ||
        state->db_object_receipt != 1U ||
        state->daemon_receipt != 1U || state->db_policy_receipt)
        return -1;
    state->db_policy_receipt = 1U;
    return 0;
}

/* Restore receipts are semantic, not a caller supplied boolean.  Each helper
 * may run only for the plan currently at the top of the real apply-order
 * stack; mark_restored then consumes the corresponding typed receipt. */
static inline int avc_bootstrap_v8_phase3_note_dynamic_key_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint32_t observed_allowed, uint64_t generation_digest,
    uint64_t receipt_digest) {
    uint32_t expected = UINT32_MAX;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT ||
        (state->key_restore_mask & (1U << index)) != 0U ||
        !generation_digest || !receipt_digest ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != index ||
        observed_allowed != state->keys[index].original_allowed)
        return -1;
    state->key_restore_generation[index] = generation_digest;
    state->key_restore_receipt[index] = receipt_digest;
    state->key_restore_mask |= 1U << index;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_object_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state, uint32_t index,
    uint64_t identity_digest, uint64_t absence_digest) {
    uint32_t expected = UINT32_MAX;
    uint32_t position;
    uint32_t kind;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        index >= AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB ||
        (state->object_restore_mask & (1U << index)) != 0U)
        return -1;
    position = index < AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET
                   ? 3U + index
                   : 11U;
    if (avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != position)
        return -1;
    kind = state->objects[index].kind;
    if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT) {
        if (identity_digest || !absence_digest) return -1;
        state->object_restore_receipt[index] = absence_digest;
    } else if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_OWNED) {
        if (identity_digest != state->objects[index].identity_digest ||
            absence_digest)
            return -1;
        state->object_restore_receipt[index] = identity_digest;
    } else {
        return -1;
    }
    state->object_restore_mask |= 1U << index;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_bind_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t source_mount_id, uint64_t restored_target_mount_id,
    uint64_t source_workspace_identity_digest,
    uint64_t target_baseline_digest, uint64_t alias_absence_digest) {
    uint32_t expected = UINT32_MAX;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        state->bind_restore_receipt || !alias_absence_digest ||
        source_mount_id != state->source_mount_id ||
        restored_target_mount_id != state->target_mount_id ||
        !source_workspace_identity_digest ||
        source_workspace_identity_digest !=
            state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_WORKSPACE]
                .live_identity_digest ||
        target_baseline_digest != state->target_baseline_digest ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != 8U)
        return -1;
    state->bind_restore_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_daemon_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t daemon_pid_start_digest, uint64_t process_absence_digest,
    uint64_t socket_identity_digest) {
    uint32_t expected = UINT32_MAX;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        state->daemon_restore_receipt || !daemon_pid_start_digest ||
        !process_absence_digest || !socket_identity_digest ||
        daemon_pid_start_digest != state->daemon_pid_start_digest ||
        socket_identity_digest !=
            state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET]
                .live_identity_digest ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != 12U)
        return -1;
    state->daemon_restore_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_db_policy_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t db_identity_digest, uint64_t policy_baseline_digest) {
    uint32_t expected = UINT32_MAX;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        db_identity_digest != state->db_live_identity_digest ||
        policy_baseline_digest != state->db_policy_baseline_digest ||
        state->db_policy_restore_receipt ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != 10U)
        return -1;
    state->db_policy_restore_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_db_object_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t identity_digest, uint64_t content_digest,
    uint64_t owner_group_digest, uint32_t mode, uint64_t context_digest,
    uint64_t size, uint64_t dev, uint64_t ino, uint64_t mnt_ns_inode,
    uint64_t mount_id, uint64_t generation_digest,
    uint64_t absence_digest) {
    uint32_t expected = UINT32_MAX;
    uint32_t kind;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        state->db_object_restore_receipt ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != 9U)
        return -1;
    kind = state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB].kind;
    if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_EXACT_BORROWED) {
        if (identity_digest !=
                state->objects[AVC_BOOTSTRAP_V8_PHASE3_OBJECT_DB]
                    .identity_digest ||
            content_digest != state->db_content_digest ||
            owner_group_digest != state->db_owner_group_digest ||
            mode != state->db_mode ||
            context_digest != state->db_context_digest ||
            size != state->db_size || dev != state->db_dev ||
            ino != state->db_ino ||
            mnt_ns_inode != state->db_mnt_ns_inode ||
            mount_id != state->db_mount_id ||
            generation_digest != state->db_generation_digest ||
            absence_digest)
            return -1;
    } else if (kind == AVC_BOOTSTRAP_V8_PHASE3_BASELINE_ABSENT) {
        if (identity_digest || content_digest || owner_group_digest || mode ||
            context_digest || size || dev || ino || generation_digest ||
            mnt_ns_inode != state->db_mnt_ns_inode ||
            mount_id != state->db_mount_id || !absence_digest)
            return -1;
    } else {
        return -1;
    }
    state->db_object_restore_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_note_manager_receipt(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint64_t manager_cert_digest, uint64_t manager_uid_digest,
    uint64_t requester_uid_digest, uint64_t requester_pid_start_digest,
    uint64_t allow_roundtrip_digest, uint64_t deny_roundtrip_digest,
    uint64_t cache_wait_receipt_digest) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->db_policy_receipt != 1U ||
        state->cleanup_complete ||
        (state->verified_mask & (1U << 10U)) == 0U ||
        !manager_cert_digest || !manager_uid_digest ||
        !requester_uid_digest ||
        requester_pid_start_digest != state->requester_pid_start_digest ||
        !allow_roundtrip_digest || !deny_roundtrip_digest ||
        allow_roundtrip_digest == deny_roundtrip_digest ||
        !cache_wait_receipt_digest ||
        state->manager_receipt)
        return -1;
    state->requester_uid_digest = requester_uid_digest;
    state->manager_receipt = 1U;
    state->manager_allow_receipt = 1U;
    state->manager_deny_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_contract_ready(
    const struct avc_bootstrap_v8_phase3_bind_contract *state) {
    return state && state->magic == AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC &&
           !state->parked && !state->cleanup_complete &&
           state->recovery_plan_count == AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT &&
           state->plan_ack_mask == AVC_BOOTSTRAP_V8_PHASE3_FULL_PLAN_MASK &&
           state->applied_mask == AVC_BOOTSTRAP_V8_PHASE3_FULL_PLAN_MASK &&
           state->applied_count == AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT &&
           state->verified_mask == AVC_BOOTSTRAP_V8_PHASE3_FULL_PLAN_MASK &&
           (state->object_live_mask & UINT32_C(0x0000003f)) ==
               UINT32_C(0x0000003f) &&
           state->bind_identity_receipt == 1U &&
           state->namespace_visibility_receipt == 1U &&
           state->proc_exe_alias_receipt == 1U &&
           state->same_inode_receipt == 1U && state->daemon_receipt == 1U &&
           state->daemon_pid_start_digest != 0U &&
           state->db_object_receipt == 1U &&
           state->db_policy_receipt == 1U && state->manager_receipt == 1U &&
           state->requester_pid_start_digest != 0U &&
           state->requester_uid_digest != 0U &&
           state->manager_allow_receipt == 1U &&
           state->manager_deny_receipt == 1U;
}

static inline int avc_bootstrap_v8_phase3_next_restore(
    const struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint32_t *position_out) {
    if (!state || !position_out ||
        state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC)
        return -1;
    for (uint32_t cursor = state->applied_count;
         cursor > 0U; --cursor) {
        uint32_t position = state->applied_order[cursor - 1U];
        if (position >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT) return -1;
        uint32_t bit = 1U << position;
        if ((state->applied_mask & bit) != 0U &&
            (state->restored_mask & bit) == 0U) {
            *position_out = position;
            return 0;
        }
    }
    return 1;
}

/* `exact_receipt=0` covers foreign-object drift, partial unmount, missing
 * same-inode, or any ambiguous restore.  Recovery stops and PARKED is sticky. */
static inline int avc_bootstrap_v8_phase3_mark_restored(
    struct avc_bootstrap_v8_phase3_bind_contract *state,
    uint32_t position, uint32_t exact_receipt) {
    uint32_t expected = 0U;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || position >= AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        exact_receipt != 1U ||
        avc_bootstrap_v8_phase3_next_restore(state, &expected) != 0 ||
        expected != position ||
        (position < AVC_BOOTSTRAP_V8_PHASE3_DYNAMIC_KEY_COUNT &&
         (state->key_restore_mask & (1U << position)) == 0U) ||
        (position >= 3U && position <= 7U &&
         (state->object_restore_mask & (1U << (position - 3U))) == 0U) ||
        (position == 8U && state->bind_restore_receipt != 1U) ||
        (position == 10U && state->db_policy_restore_receipt != 1U) ||
        (position == 9U && state->db_object_restore_receipt != 1U) ||
        (position == 11U &&
         (state->object_restore_mask &
          (1U << AVC_BOOTSTRAP_V8_PHASE3_OBJECT_SOCKET)) == 0U) ||
        (position == 12U && state->daemon_restore_receipt != 1U)) {
        if (state) state->parked = 1U;
        return -1;
    }
    state->restored_mask |= 1U << position;
    state->restored_count += 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase3_mark_clean(
    struct avc_bootstrap_v8_phase3_bind_contract *state) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE3_BIND_MAGIC ||
        state->parked || state->cleanup_complete ||
        state->recovery_plan_count != AVC_BOOTSTRAP_V8_PHASE3_PLAN_COUNT ||
        state->applied_mask != state->restored_mask ||
        state->applied_count != state->restored_count)
        return -1;
    state->cleanup_complete = 1U;
    state->manager_receipt = 0U;
    state->manager_allow_receipt = 0U;
    state->manager_deny_receipt = 0U;
    state->daemon_receipt = 0U;
    state->db_object_receipt = 0U;
    state->db_policy_receipt = 0U;
    state->db_live_identity_digest = 0U;
    state->db_object_restore_receipt = 0U;
    state->db_policy_restore_receipt = 0U;
    state->bind_restore_receipt = 0U;
    state->daemon_restore_receipt = 0U;
    state->daemon_pid_start_digest = 0U;
    state->requester_pid_start_digest = 0U;
    state->requester_uid_digest = 0U;
    state->bind_identity_receipt = 0U;
    state->namespace_visibility_receipt = 0U;
    state->proc_exe_alias_receipt = 0U;
    state->same_inode_receipt = 0U;
    state->alias_mount_id = 0U;
    state->workspace_identity_digest = 0U;
    state->namespace_visibility_digest = 0U;
    return 0;
}

static inline void avc_bootstrap_v8_phase3_park(
    struct avc_bootstrap_v8_phase3_bind_contract *state) {
    if (state) state->parked = 1U;
}

#endif
