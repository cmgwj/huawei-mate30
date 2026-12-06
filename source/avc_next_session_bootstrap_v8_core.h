#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_CORE_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_CORE_H

#include <stdint.h>

#define AVC_BOOTSTRAP_V8_TARGET_COUNT 6U

enum avc_bootstrap_v8_phase {
    AVC_BOOTSTRAP_V8_FRESH = 0,
    AVC_BOOTSTRAP_V8_GATED = 1,
    AVC_BOOTSTRAP_V8_WATCHDOG_READY = 2,
    AVC_BOOTSTRAP_V8_THRESHOLD_RAISED = 3,
    AVC_BOOTSTRAP_V8_GRANTS_PARTIAL = 4,
    AVC_BOOTSTRAP_V8_HOLD_READY = 5,
    AVC_BOOTSTRAP_V8_RECOVERING = 6,
    AVC_BOOTSTRAP_V8_CLEAN = 7,
    AVC_BOOTSTRAP_V8_PARKED = 8,
};

enum avc_bootstrap_v8_operation {
    AVC_BOOTSTRAP_V8_OP_MINIMAL_GATE = 1,
    AVC_BOOTSTRAP_V8_OP_ARM_WATCHDOG = 2,
    AVC_BOOTSTRAP_V8_OP_PUBLISH_THRESHOLD_PLAN = 3,
    AVC_BOOTSTRAP_V8_OP_RAISE_THRESHOLD = 4,
    AVC_BOOTSTRAP_V8_OP_VERIFY_RAISED = 5,
    AVC_BOOTSTRAP_V8_OP_HEAVY_GATE = 6,
    AVC_BOOTSTRAP_V8_OP_CAUSE_TARGET0 = 7,
    AVC_BOOTSTRAP_V8_OP_PUBLISH_GRANT_PLAN = 8,
    AVC_BOOTSTRAP_V8_OP_PATCH_GRANT = 9,
    AVC_BOOTSTRAP_V8_OP_VERIFY_GRANT = 10,
    AVC_BOOTSTRAP_V8_OP_FINAL_HOLD_GATE = 11,
    AVC_BOOTSTRAP_V8_OP_CLEANUP = 12,
};

enum avc_bootstrap_v8_callback_result {
    /* Full operation receipt.  For CLEANUP this is stronger than "attempted":
     * every possibly published/applied grant has been restored in reverse
     * order, the threshold is restored and independently verified, and every
     * adapter-owned watchdog/child/FD is confirmed disarmed or normally
     * reaped.  No maybe-live owner remains. */
    AVC_BOOTSTRAP_V8_CALLBACK_OK = 0,
    /* The current operation is proven to have had no externally visible side
     * effect.  In particular ARM_WATCHDOG has no live child or retained FD,
     * a publish did not become visible, and a mutation did not occur.  A plain
     * errno without that proof must not be mapped to NO_CHANGE. */
    AVC_BOOTSTRAP_V8_CALLBACK_NO_CHANGE = 1,
    /* The operation may have taken effect, partially or fully.  The core
     * records conservative ownership/plan bounds and invokes CLEANUP; any
     * cleanup result other than OK terminates PARKED with evidence retained. */
    AVC_BOOTSTRAP_V8_CALLBACK_AMBIGUOUS = 2,
};

enum avc_bootstrap_v8_result {
    AVC_BOOTSTRAP_V8_RESULT_HOLD_READY = 0,
    AVC_BOOTSTRAP_V8_RESULT_CLEAN_REFUSAL = 10,
    AVC_BOOTSTRAP_V8_RESULT_CLEAN_RECOVERY = 11,
    AVC_BOOTSTRAP_V8_RESULT_PARKED = 21,
};

enum avc_bootstrap_v8_mutation {
    AVC_BOOTSTRAP_V8_MUTATION_NONE = 0,
    AVC_BOOTSTRAP_V8_MUTATION_THRESHOLD = 1,
    AVC_BOOTSTRAP_V8_MUTATION_GRANT = 2,
};

struct avc_bootstrap_v8_state {
    uint32_t phase;
    uint32_t watchdog_ready;
    uint32_t threshold_plan_ready;
    uint32_t threshold_owner;
    uint32_t threshold_mutated;
    uint32_t grant_plans;
    uint32_t grants_applied;
    uint32_t first_mutation;
    uint32_t mutation_count;
    uint32_t cleanup_receipt;
};

struct avc_bootstrap_v8_ops {
    int (*invoke)(void *opaque, uint32_t operation, uint32_t index);
};

int avc_bootstrap_v8_execute(const struct avc_bootstrap_v8_ops *ops,
                             void *opaque,
                             struct avc_bootstrap_v8_state *state);

/* Offline state-shape predicate only.  It does not read the live watchdog,
 * threshold, or AVC nodes and therefore must never be the sole live authority
 * to start a daemon.  A phase-2 adapter must obtain a same-process final live
 * receipt immediately before launch. */
int avc_bootstrap_v8_daemon_start_allowed(
    const struct avc_bootstrap_v8_state *state);

#endif
