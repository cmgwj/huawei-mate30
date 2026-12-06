#include "avc_next_session_bootstrap_v8_core.h"

#include <stddef.h>

static int invoke(const struct avc_bootstrap_v8_ops *ops, void *opaque,
                  uint32_t operation, uint32_t index) {
    if (!ops || !ops->invoke) return AVC_BOOTSTRAP_V8_CALLBACK_NO_CHANGE;
    int result = ops->invoke(opaque, operation, index);
    if (result < AVC_BOOTSTRAP_V8_CALLBACK_OK ||
        result > AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS)
        return AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS;
    return result;
}

static void record_mutation(struct avc_bootstrap_v8_state *state,
                            uint32_t mutation) {
    if (!state->mutation_count) state->first_mutation = mutation;
    ++state->mutation_count;
}

static int recover(const struct avc_bootstrap_v8_ops *ops, void *opaque,
                   struct avc_bootstrap_v8_state *state) {
    state->phase = AVC_BOOTSTRAP_V8_RECOVERING;
    int result = invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_CLEANUP,
                        state->grant_plans);
    if (result != AVC_BOOTSTRAP_V8_CALLBACK_OK) {
        state->phase = AVC_BOOTSTRAP_V8_PARKED;
        /* Preserve every maybe-live owner/plan bit.  PARKED means cleanup is
         * unproven; clearing these fields would falsely claim release. */
        return AVC_BOOTSTRAP_V8_RESULT_PARKED;
    }
    state->phase = AVC_BOOTSTRAP_V8_CLEAN;
    state->watchdog_ready = 0U;
    state->threshold_owner = 0U;
    state->threshold_mutated = 0U;
    state->grants_applied = 0U;
    state->cleanup_receipt = 1U;
    return AVC_BOOTSTRAP_V8_RESULT_CLEAN_RECOVERY;
}

int avc_bootstrap_v8_execute(const struct avc_bootstrap_v8_ops *ops,
                             void *opaque,
                             struct avc_bootstrap_v8_state *state) {
    if (!state) return AVC_BOOTSTRAP_V8_RESULT_CLEAN_REFUSAL;
    *state = (struct avc_bootstrap_v8_state){0};
    state->phase = AVC_BOOTSTRAP_V8_FRESH;

    if (invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_MINIMAL_GATE, 0U) !=
        AVC_BOOTSTRAP_V8_CALLBACK_OK)
        return AVC_BOOTSTRAP_V8_RESULT_CLEAN_REFUSAL;
    state->phase = AVC_BOOTSTRAP_V8_GATED;

    int result =
        invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_ARM_WATCHDOG, 0U);
    if (result == AVC_BOOTSTRAP_V8_CALLBACK_NO_CHANGE)
        return AVC_BOOTSTRAP_V8_RESULT_CLEAN_REFUSAL;
    if (result == AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS) {
        state->watchdog_ready = 1U;
        return recover(ops, opaque, state);
    }
    state->watchdog_ready = 1U;
    state->phase = AVC_BOOTSTRAP_V8_WATCHDOG_READY;

    result = invoke(ops, opaque,
                    AVC_BOOTSTRAP_V8_OP_PUBLISH_THRESHOLD_PLAN, 0U);
    if (result != AVC_BOOTSTRAP_V8_CALLBACK_OK) {
        if (result == AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS)
            state->threshold_plan_ready = 1U;
        return recover(ops, opaque, state);
    }
    state->threshold_plan_ready = 1U;

    result = invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_RAISE_THRESHOLD, 0U);
    if (result == AVC_BOOTSTRAP_V8_CALLBACK_NO_CHANGE)
        return recover(ops, opaque, state);
    /* OK means applied; AMBIGUOUS means possibly applied.  Both must enter
     * the conservative mutation ledger before cleanup is attempted. */
    state->threshold_owner = 1U;
    state->threshold_mutated = 1U;
    record_mutation(state, AVC_BOOTSTRAP_V8_MUTATION_THRESHOLD);
    if (result == AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS)
        return recover(ops, opaque, state);
    state->phase = AVC_BOOTSTRAP_V8_THRESHOLD_RAISED;

    if (invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_VERIFY_RAISED, 0U) !=
            AVC_BOOTSTRAP_V8_CALLBACK_OK ||
        invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_HEAVY_GATE, 0U) !=
            AVC_BOOTSTRAP_V8_CALLBACK_OK ||
        invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_CAUSE_TARGET0, 0U) !=
            AVC_BOOTSTRAP_V8_CALLBACK_OK)
        return recover(ops, opaque, state);

    for (uint32_t index = 0U; index < AVC_BOOTSTRAP_V8_TARGET_COUNT; ++index) {
        result = invoke(ops, opaque,
                        AVC_BOOTSTRAP_V8_OP_PUBLISH_GRANT_PLAN, index);
        if (result != AVC_BOOTSTRAP_V8_CALLBACK_OK) {
            if (result == AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS)
                state->grant_plans = index + 1U;
            return recover(ops, opaque, state);
        }
        state->grant_plans = index + 1U;

        result = invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_PATCH_GRANT, index);
        if (result != AVC_BOOTSTRAP_V8_CALLBACK_OK) {
            if (result == AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS) {
                state->grants_applied = index + 1U;
                record_mutation(state, AVC_BOOTSTRAP_V8_MUTATION_GRANT);
            }
            return recover(ops, opaque, state);
        }
        state->grants_applied = index + 1U;
        record_mutation(state, AVC_BOOTSTRAP_V8_MUTATION_GRANT);
        state->phase = AVC_BOOTSTRAP_V8_GRANTS_PARTIAL;

        if (invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_VERIFY_GRANT, index) !=
            AVC_BOOTSTRAP_V8_CALLBACK_OK)
            return recover(ops, opaque, state);
    }

    if (invoke(ops, opaque, AVC_BOOTSTRAP_V8_OP_FINAL_HOLD_GATE, 0U) !=
        AVC_BOOTSTRAP_V8_CALLBACK_OK)
        return recover(ops, opaque, state);
    if (state->watchdog_ready != 1U ||
        state->threshold_plan_ready != 1U ||
        state->threshold_owner != 1U ||
        state->threshold_mutated != 1U ||
        state->first_mutation != AVC_BOOTSTRAP_V8_MUTATION_THRESHOLD ||
        state->mutation_count != AVC_BOOTSTRAP_V8_TARGET_COUNT + 1U ||
        state->grants_applied != AVC_BOOTSTRAP_V8_TARGET_COUNT ||
        state->grant_plans != AVC_BOOTSTRAP_V8_TARGET_COUNT ||
        state->cleanup_receipt != 0U)
        return recover(ops, opaque, state);

    state->phase = AVC_BOOTSTRAP_V8_HOLD_READY;
    return AVC_BOOTSTRAP_V8_RESULT_HOLD_READY;
}

int avc_bootstrap_v8_daemon_start_allowed(
    const struct avc_bootstrap_v8_state *state) {
    return state && state->phase == AVC_BOOTSTRAP_V8_HOLD_READY &&
           state->watchdog_ready == 1U &&
           state->threshold_plan_ready == 1U &&
           state->threshold_owner == 1U &&
           state->threshold_mutated == 1U &&
           state->first_mutation == AVC_BOOTSTRAP_V8_MUTATION_THRESHOLD &&
           state->mutation_count == AVC_BOOTSTRAP_V8_TARGET_COUNT + 1U &&
           state->grants_applied == AVC_BOOTSTRAP_V8_TARGET_COUNT &&
           state->grant_plans == AVC_BOOTSTRAP_V8_TARGET_COUNT &&
           state->cleanup_receipt == 0U;
}
