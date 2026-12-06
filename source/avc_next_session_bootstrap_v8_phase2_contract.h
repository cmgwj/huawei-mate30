#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE2_CONTRACT_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE2_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#define AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT 6U
#define AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC 0x56385032U

/* These are kernel AVC-cache class numbers after the vendor class mapping,
 * not the raw selinuxfs policy class indexes. */
struct avc_bootstrap_v8_phase2_target {
    uint32_t ssid;
    uint32_t tsid;
    uint16_t tclass;
    uint16_t reserved;
    uint32_t permission;
};

static const struct avc_bootstrap_v8_phase2_target
    avc_bootstrap_v8_phase2_targets[AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT] = {
        {1876U, 1876U, 5U, 0U, 0x000800e4U},
        {1876U, 1743U, 7U, 0U, 0x02040000U},
        {1876U, 28U, 13U, 0U, 0x00000004U},
        {1876U, 1015U, 8U, 0U, 0x3e04203eU},
        {1876U, 1015U, 7U, 0U, 0x02044c3eU},
        {1876U, 28U, 8U, 0U, 0x0600000cU},
};

struct avc_bootstrap_v8_phase2_contract {
    uint32_t magic;
    uint32_t caused_mask;
    uint32_t recovery_plan_count;
    uint32_t plan_count;
    uint32_t applied_count;
    uint32_t verified_count;
    uint32_t final_receipt;
    uint32_t cleanup_count;
    uint32_t parked;
};

static inline void avc_bootstrap_v8_phase2_contract_init(
    struct avc_bootstrap_v8_phase2_contract *state) {
    if (!state) return;
    *state = (struct avc_bootstrap_v8_phase2_contract){
        .magic = AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC,
    };
}

static inline int avc_bootstrap_v8_phase2_targets_unique(void) {
    for (uint32_t i = 0; i < AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT; ++i) {
        const struct avc_bootstrap_v8_phase2_target *a =
            &avc_bootstrap_v8_phase2_targets[i];
        if (!a->ssid || !a->tsid || !a->tclass || a->reserved ||
            !a->permission)
            return 0;
        for (uint32_t j = 0; j < i; ++j) {
            const struct avc_bootstrap_v8_phase2_target *b =
                &avc_bootstrap_v8_phase2_targets[j];
            if (a->ssid == b->ssid && a->tsid == b->tsid &&
                a->tclass == b->tclass)
                return 0;
        }
    }
    return 1;
}

static inline int avc_bootstrap_v8_phase2_patched_allowed(
    uint32_t index, uint32_t original, uint32_t *patched_out) {
    if (!patched_out || index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    *patched_out = original | avc_bootstrap_v8_phase2_targets[index].permission;
    return 0;
}

/* Each target gets its own bounded causal receipt.  Index zero is caused by
 * CAUSE_TARGET0 before any grant exists.  Indices one through five are caused
 * inside their matching PUBLISH_GRANT_PLAN callback, after target zero has
 * already been patched and verified.  This ordering avoids a watchdog
 * cleanup interval without the target-zero CAP_KILL grant. */
static inline int avc_bootstrap_v8_phase2_mark_caused(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t index) {
    uint32_t prior_mask = index == 0U ? 0U : (1U << index) - 1U;
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked || index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        state->caused_mask != prior_mask || state->plan_count != index ||
        state->applied_count != index || state->verified_count != index)
        return -1;
    state->caused_mask |= 1U << index;
    return 0;
}

/* The real shared watchdog ledger is published before the logical plan
 * acknowledgement.  This separate bound preserves recovery authority if the
 * callback fails between those two events. */
static inline int avc_bootstrap_v8_phase2_note_recovery_plan(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t index) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked || index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        state->recovery_plan_count != index || state->plan_count != index ||
        state->applied_count != index || state->verified_count != index ||
        state->caused_mask != ((1U << (index + 1U)) - 1U))
        return -1;
    state->recovery_plan_count = index + 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_publish_plan(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t index) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked ||
        index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        (state->caused_mask & (1U << index)) == 0U ||
        state->recovery_plan_count != index + 1U ||
        index != state->plan_count || state->applied_count != index ||
        state->verified_count != index ||
        state->caused_mask != ((1U << (index + 1U)) - 1U))
        return -1;
    state->plan_count = index + 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_mark_applied(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t index) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked || index != state->applied_count ||
        state->plan_count != index + 1U || state->verified_count != index ||
        index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    state->applied_count = index + 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_mark_verified(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t index) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked || index != state->verified_count ||
        state->plan_count != index + 1U ||
        state->applied_count != index + 1U ||
        index >= AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    state->verified_count = index + 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_publish_final_receipt(
    struct avc_bootstrap_v8_phase2_contract *state) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        state->parked || state->final_receipt ||
        state->caused_mask !=
            ((1U << AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT) - 1U) ||
        state->plan_count != AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        state->recovery_plan_count != AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        state->applied_count != AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        state->verified_count != AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    state->final_receipt = 1U;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_ready(
    const struct avc_bootstrap_v8_phase2_contract *state) {
    return state &&
           state->magic == AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC &&
           !state->parked && state->final_receipt == 1U &&
           state->caused_mask ==
               ((1U << AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT) - 1U) &&
           state->plan_count == AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT &&
           state->recovery_plan_count ==
               AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT &&
           state->applied_count == AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT &&
           state->verified_count == AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT &&
           state->cleanup_count == 0U;
}

/* Returns the next grant index to restore.  Plans, not acknowledgements,
 * define the conservative recovery bound. */
static inline int avc_bootstrap_v8_phase2_next_restore(
    const struct avc_bootstrap_v8_phase2_contract *state,
    uint32_t restored_count, uint32_t *index_out) {
    if (!state || !index_out ||
        state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        restored_count >= state->recovery_plan_count ||
        state->recovery_plan_count > AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    *index_out = state->recovery_plan_count - 1U - restored_count;
    return 0;
}

/* Cleanup may conservatively discover a shared watchdog plan which became
 * visible immediately before its logical acknowledgement failed.  The
 * caller may adopt only a larger exact shared-ledger bound; this function is
 * never an authority to invent a recovery record. */
static inline int avc_bootstrap_v8_phase2_adopt_recovery_bound(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t count) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        count > AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        count < state->recovery_plan_count || count < state->plan_count)
        return -1;
    state->recovery_plan_count = count;
    return 0;
}

/* Reconcile the parent/core acknowledgement with the release-published
 * shared ledger.  `actual_count` is derived from node_plan_ready plus the
 * real extra-plan array.  A crash between that publication and the audit
 * counter may leave shared_receipt_count smaller, never larger. */
static inline int avc_bootstrap_v8_phase2_reconcile_recovery_bound(
    uint32_t core_count, uint32_t contract_count,
    uint32_t shared_receipt_count, uint32_t actual_count,
    uint32_t *bound_out) {
    if (!bound_out || actual_count > AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT ||
        core_count > actual_count || contract_count > actual_count ||
        shared_receipt_count > actual_count)
        return -1;
    *bound_out = actual_count;
    return 0;
}

static inline int avc_bootstrap_v8_phase2_mark_clean(
    struct avc_bootstrap_v8_phase2_contract *state, uint32_t restored_count) {
    if (!state || state->magic != AVC_BOOTSTRAP_V8_PHASE2_RECEIPT_MAGIC ||
        restored_count != state->recovery_plan_count ||
        restored_count > AVC_BOOTSTRAP_V8_PHASE2_TARGET_COUNT)
        return -1;
    state->cleanup_count = restored_count;
    state->final_receipt = 0U;
    state->applied_count = 0U;
    state->verified_count = 0U;
    state->plan_count = 0U;
    state->recovery_plan_count = 0U;
    state->caused_mask = 0U;
    return 0;
}

static inline void avc_bootstrap_v8_phase2_park(
    struct avc_bootstrap_v8_phase2_contract *state) {
    if (state) state->parked = 1U;
}

#endif
