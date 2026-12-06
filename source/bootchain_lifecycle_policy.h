#ifndef TAS305_BOOTCHAIN_LIFECYCLE_POLICY_H
#define TAS305_BOOTCHAIN_LIFECYCLE_POLICY_H

#include <stdint.h>

/* Pure, syscall-free policy shared by the production candidate and the host
 * exhaustive model.  Numeric values are stable so IR/model reports can name
 * exact transitions without depending on compiler enum layout. */
enum tas305_bootchain_parent_state {
    TAS305_BC_PARENT_INVALID = 0,
    TAS305_BC_PARENT_PREWRITE_READY = 1,
    TAS305_BC_PARENT_OP5_INFLIGHT = 2,
    TAS305_BC_PARENT_WAIT_CHILD = 3,
    TAS305_BC_PARENT_TERMINATE_CHILD = 4,
    TAS305_BC_PARENT_SAFE_RELEASE_PENDING = 5,
    TAS305_BC_PARENT_CANCEL_PENDING = 6,
    TAS305_BC_PARENT_PERMANENT_HOLD = 7,
    TAS305_BC_PARENT_DONE = 8,
};

enum tas305_bootchain_parent_event {
    TAS305_BC_PARENT_EVENT_PREWRITE_ABORT = 1,
    TAS305_BC_PARENT_EVENT_REQUEST_OP5 = 2,
    TAS305_BC_PARENT_EVENT_OP5_AMBIGUOUS = 3,
    TAS305_BC_PARENT_EVENT_OP5_COMPLETED_ERROR = 4,
    TAS305_BC_PARENT_EVENT_OP5_COMPLETED_OK = 5,
    TAS305_BC_PARENT_EVENT_CHILD_EXIT_PROVED = 6,
    TAS305_BC_PARENT_EVENT_CHILD_EXIT_UNPROVED = 7,
    TAS305_BC_PARENT_EVENT_HOLDER_RELEASE_PROVED = 8,
    TAS305_BC_PARENT_EVENT_HOLDER_RELEASE_UNPROVED = 9,
    TAS305_BC_PARENT_EVENT_HOLDER_CANCEL_PROVED = 10,
    TAS305_BC_PARENT_EVENT_HOLDER_CANCEL_UNPROVED = 11,
    TAS305_BC_PARENT_EVENT_HOLDER_PROOF_LOST = 12,
};

enum tas305_bootchain_parent_action {
    TAS305_BC_PARENT_ACTION_NONE = 0,
    TAS305_BC_PARENT_ACTION_CALL_OP5 = 1,
    TAS305_BC_PARENT_ACTION_WAIT_CHILD = 2,
    TAS305_BC_PARENT_ACTION_TERMINATE_CHILD = 3,
    TAS305_BC_PARENT_ACTION_SAFE_RELEASE_HOLDER = 4,
    TAS305_BC_PARENT_ACTION_CANCEL_HOLDER = 5,
    TAS305_BC_PARENT_ACTION_PERMANENT_HOLD = 6,
};

struct tas305_bootchain_parent_policy {
    uint32_t state;
    uint32_t op5_calls;
    uint32_t broker_response_complete;
    uint32_t child_exit_proved;
};

void tas305_bootchain_parent_policy_init(
    struct tas305_bootchain_parent_policy *policy);
int tas305_bootchain_parent_policy_step(
    struct tas305_bootchain_parent_policy *policy, uint32_t event,
    uint32_t *action);
int tas305_bootchain_parent_policy_valid(
    const struct tas305_bootchain_parent_policy *policy);

enum tas305_bootchain_holder_state {
    TAS305_BC_HOLDER_INVALID = 0,
    TAS305_BC_HOLDER_ACTIVE = 1,
    TAS305_BC_HOLDER_PERMANENT_HOLD = 2,
    TAS305_BC_HOLDER_RELEASED = 3,
};

enum tas305_bootchain_holder_event {
    TAS305_BC_HOLDER_EVENT_SAFE_RELEASE_TOKEN = 1,
    TAS305_BC_HOLDER_EVENT_CANCEL_TOKEN = 2,
    TAS305_BC_HOLDER_EVENT_CONTROL_EOF = 3,
    TAS305_BC_HOLDER_EVENT_CONTROL_INVALID = 4,
    TAS305_BC_HOLDER_EVENT_BROKER_HUP = 5,
    TAS305_BC_HOLDER_EVENT_BROKER_ERROR = 6,
    TAS305_BC_HOLDER_EVENT_POLL_ERROR = 7,
};

enum tas305_bootchain_holder_action {
    TAS305_BC_HOLDER_ACTION_NONE = 0,
    TAS305_BC_HOLDER_ACTION_RELEASE_SAFE = 1,
    TAS305_BC_HOLDER_ACTION_RELEASE_CANCEL = 2,
    TAS305_BC_HOLDER_ACTION_PERMANENT_HOLD = 3,
};

struct tas305_bootchain_holder_policy {
    uint32_t state;
    uint32_t parent_gone;
    uint32_t broker_closed;
    uint32_t safe_release_token;
};

void tas305_bootchain_holder_policy_init(
    struct tas305_bootchain_holder_policy *policy);
int tas305_bootchain_holder_policy_step(
    struct tas305_bootchain_holder_policy *policy, uint32_t event,
    uint32_t *action);
int tas305_bootchain_holder_policy_valid(
    const struct tas305_bootchain_holder_policy *policy);

#endif
