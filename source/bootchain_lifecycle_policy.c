#include "bootchain_lifecycle_policy.h"

#include <stddef.h>

#if defined(__clang__) || defined(__GNUC__)
#define TAS305_BC_NOINLINE __attribute__((noinline))
#else
#define TAS305_BC_NOINLINE
#endif

void tas305_bootchain_parent_policy_init(
    struct tas305_bootchain_parent_policy *policy) {
    if (!policy) return;
    policy->state = TAS305_BC_PARENT_PREWRITE_READY;
    policy->op5_calls = 0;
    policy->broker_response_complete = 0;
    policy->child_exit_proved = 0;
}

int tas305_bootchain_parent_policy_valid(
    const struct tas305_bootchain_parent_policy *policy) {
    if (!policy || policy->state < TAS305_BC_PARENT_PREWRITE_READY ||
        policy->state > TAS305_BC_PARENT_DONE || policy->op5_calls > 1U ||
        policy->broker_response_complete > 1U ||
        policy->child_exit_proved > 1U)
        return 0;
    if (!policy->op5_calls &&
        (policy->broker_response_complete || policy->child_exit_proved ||
         (policy->state != TAS305_BC_PARENT_PREWRITE_READY &&
          policy->state != TAS305_BC_PARENT_CANCEL_PENDING &&
          policy->state != TAS305_BC_PARENT_PERMANENT_HOLD &&
          policy->state != TAS305_BC_PARENT_DONE)))
        return 0;
    if ((policy->state == TAS305_BC_PARENT_SAFE_RELEASE_PENDING ||
         (policy->state == TAS305_BC_PARENT_DONE && policy->op5_calls)) &&
        (!policy->broker_response_complete || !policy->child_exit_proved))
        return 0;
    return 1;
}

TAS305_BC_NOINLINE int tas305_bootchain_parent_policy_step(
    struct tas305_bootchain_parent_policy *policy, uint32_t event,
    uint32_t *action) {
    if (!policy || !action || !tas305_bootchain_parent_policy_valid(policy))
        return -1;
    *action = TAS305_BC_PARENT_ACTION_NONE;
    if (policy->state == TAS305_BC_PARENT_PERMANENT_HOLD) {
        *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
        return 0;
    }
    if (policy->state == TAS305_BC_PARENT_DONE) return 0;
    if (event == TAS305_BC_PARENT_EVENT_HOLDER_PROOF_LOST) {
        policy->state = TAS305_BC_PARENT_PERMANENT_HOLD;
        *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
        return 0;
    }

    switch (policy->state) {
        case TAS305_BC_PARENT_PREWRITE_READY:
            if (event == TAS305_BC_PARENT_EVENT_PREWRITE_ABORT) {
                policy->state = TAS305_BC_PARENT_CANCEL_PENDING;
                *action = TAS305_BC_PARENT_ACTION_CANCEL_HOLDER;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_REQUEST_OP5 &&
                !policy->op5_calls) {
                policy->op5_calls = 1;
                policy->state = TAS305_BC_PARENT_OP5_INFLIGHT;
                *action = TAS305_BC_PARENT_ACTION_CALL_OP5;
                return 0;
            }
            break;
        case TAS305_BC_PARENT_OP5_INFLIGHT:
            if (event == TAS305_BC_PARENT_EVENT_OP5_AMBIGUOUS) {
                policy->state = TAS305_BC_PARENT_PERMANENT_HOLD;
                *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_OP5_COMPLETED_ERROR) {
                policy->broker_response_complete = 1;
                policy->state = TAS305_BC_PARENT_TERMINATE_CHILD;
                *action = TAS305_BC_PARENT_ACTION_TERMINATE_CHILD;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_OP5_COMPLETED_OK) {
                policy->broker_response_complete = 1;
                policy->state = TAS305_BC_PARENT_WAIT_CHILD;
                *action = TAS305_BC_PARENT_ACTION_WAIT_CHILD;
                return 0;
            }
            break;
        case TAS305_BC_PARENT_WAIT_CHILD:
            if (event == TAS305_BC_PARENT_EVENT_CHILD_EXIT_PROVED) {
                policy->child_exit_proved = 1;
                policy->state = TAS305_BC_PARENT_SAFE_RELEASE_PENDING;
                *action = TAS305_BC_PARENT_ACTION_SAFE_RELEASE_HOLDER;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_CHILD_EXIT_UNPROVED) {
                policy->state = TAS305_BC_PARENT_TERMINATE_CHILD;
                *action = TAS305_BC_PARENT_ACTION_TERMINATE_CHILD;
                return 0;
            }
            break;
        case TAS305_BC_PARENT_TERMINATE_CHILD:
            if (event == TAS305_BC_PARENT_EVENT_CHILD_EXIT_PROVED) {
                policy->child_exit_proved = 1;
                policy->state = TAS305_BC_PARENT_SAFE_RELEASE_PENDING;
                *action = TAS305_BC_PARENT_ACTION_SAFE_RELEASE_HOLDER;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_CHILD_EXIT_UNPROVED) {
                policy->state = TAS305_BC_PARENT_PERMANENT_HOLD;
                *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
                return 0;
            }
            break;
        case TAS305_BC_PARENT_SAFE_RELEASE_PENDING:
            if (event == TAS305_BC_PARENT_EVENT_HOLDER_RELEASE_PROVED) {
                policy->state = TAS305_BC_PARENT_DONE;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_HOLDER_RELEASE_UNPROVED) {
                policy->state = TAS305_BC_PARENT_PERMANENT_HOLD;
                *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
                return 0;
            }
            break;
        case TAS305_BC_PARENT_CANCEL_PENDING:
            if (event == TAS305_BC_PARENT_EVENT_HOLDER_CANCEL_PROVED) {
                policy->state = TAS305_BC_PARENT_DONE;
                return 0;
            }
            if (event == TAS305_BC_PARENT_EVENT_HOLDER_CANCEL_UNPROVED) {
                policy->state = TAS305_BC_PARENT_PERMANENT_HOLD;
                *action = TAS305_BC_PARENT_ACTION_PERMANENT_HOLD;
                return 0;
            }
            break;
        default:
            break;
    }
    return -1;
}

void tas305_bootchain_holder_policy_init(
    struct tas305_bootchain_holder_policy *policy) {
    if (!policy) return;
    policy->state = TAS305_BC_HOLDER_ACTIVE;
    policy->parent_gone = 0;
    policy->broker_closed = 0;
    policy->safe_release_token = 0;
}

int tas305_bootchain_holder_policy_valid(
    const struct tas305_bootchain_holder_policy *policy) {
    if (!policy || policy->state < TAS305_BC_HOLDER_ACTIVE ||
        policy->state > TAS305_BC_HOLDER_RELEASED ||
        policy->parent_gone > 1U || policy->broker_closed > 1U ||
        policy->safe_release_token > 1U)
        return 0;
    if (policy->state == TAS305_BC_HOLDER_RELEASED &&
        policy->safe_release_token && !policy->broker_closed)
        return 0;
    return 1;
}

TAS305_BC_NOINLINE int tas305_bootchain_holder_policy_step(
    struct tas305_bootchain_holder_policy *policy, uint32_t event,
    uint32_t *action) {
    if (!policy || !action || !tas305_bootchain_holder_policy_valid(policy))
        return -1;
    *action = TAS305_BC_HOLDER_ACTION_NONE;
    if (policy->state == TAS305_BC_HOLDER_PERMANENT_HOLD) {
        *action = TAS305_BC_HOLDER_ACTION_PERMANENT_HOLD;
        return 0;
    }
    if (policy->state == TAS305_BC_HOLDER_RELEASED) return 0;

    switch (event) {
        case TAS305_BC_HOLDER_EVENT_SAFE_RELEASE_TOKEN:
            policy->safe_release_token = 1;
            if (policy->broker_closed) {
                policy->state = TAS305_BC_HOLDER_RELEASED;
                *action = TAS305_BC_HOLDER_ACTION_RELEASE_SAFE;
            }
            return 0;
        case TAS305_BC_HOLDER_EVENT_CANCEL_TOKEN:
            policy->safe_release_token = 0;
            policy->state = TAS305_BC_HOLDER_RELEASED;
            *action = TAS305_BC_HOLDER_ACTION_RELEASE_CANCEL;
            return 0;
        case TAS305_BC_HOLDER_EVENT_CONTROL_EOF:
        case TAS305_BC_HOLDER_EVENT_CONTROL_INVALID:
            policy->parent_gone = 1;
            if (policy->broker_closed && !policy->safe_release_token) {
                policy->state = TAS305_BC_HOLDER_PERMANENT_HOLD;
                *action = TAS305_BC_HOLDER_ACTION_PERMANENT_HOLD;
            }
            return 0;
        case TAS305_BC_HOLDER_EVENT_BROKER_HUP:
            policy->broker_closed = 1;
            if (policy->safe_release_token) {
                policy->state = TAS305_BC_HOLDER_RELEASED;
                *action = TAS305_BC_HOLDER_ACTION_RELEASE_SAFE;
            } else if (policy->parent_gone) {
                policy->state = TAS305_BC_HOLDER_PERMANENT_HOLD;
                *action = TAS305_BC_HOLDER_ACTION_PERMANENT_HOLD;
            }
            return 0;
        case TAS305_BC_HOLDER_EVENT_BROKER_ERROR:
        case TAS305_BC_HOLDER_EVENT_POLL_ERROR:
            policy->state = TAS305_BC_HOLDER_PERMANENT_HOLD;
            *action = TAS305_BC_HOLDER_ACTION_PERMANENT_HOLD;
            return 0;
        default:
            return -1;
    }
}

#undef TAS305_BC_NOINLINE
