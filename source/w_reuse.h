#ifndef TAS305_W_REUSE_H
#define TAS305_W_REUSE_H

#include "capture.h"

#include <stdatomic.h>
#include <stdint.h>
#include <sys/types.h>

enum w_reuse_stage {
    W_REUSE_ERROR = -1,
    W_REUSE_INITIAL = 0,
    W_REUSE_CALIBRATED = 1,
    W_REUSE_CHAIN_HELD = 2,
    W_REUSE_WAIT_ENTER = 3,
    W_REUSE_WAIT_RETURN = 4,
    W_REUSE_SELECT_ENTER = 5,
    W_REUSE_SELECT_RETURN = 6,
    W_REUSE_SECOND_CALIBRATED = 8,
    W_REUSE_SECOND_SELECT_ENTER = 9,
    W_REUSE_SECOND_SELECT_RETURN = 10,
    W_REUSE_THIRD_CALIBRATED = 11,
    W_REUSE_THIRD_SELECT_ENTER = 12,
    W_REUSE_THIRD_SELECT_RETURN = 13,
    W_REUSE_POST_CLEANUP_ENTER = 14,
    W_REUSE_CLEAN_EXIT = 15
};

struct w_reuse_context {
    _Atomic int stage;
    _Atomic int go_chain_lock;
    _Atomic int go_source_wait;
    _Atomic int go_reuse_select;
    _Atomic int go_second_calibration;
    _Atomic int go_second_select;
    _Atomic int go_third_calibration;
    _Atomic int go_third_select;
    _Atomic int go_post_cleanup;
    _Atomic int abort_pre_requeue;
    uint32_t *source_word;
    uint32_t *target_pi_word;
    uint32_t *chain_pi_word;
    unsigned planned_passes; /* exactly 2 for the single-f_op bridge; 3 legacy */
    uint64_t main_task;
    uint64_t parent_value;
    uint64_t right_value;
    uint64_t left_value;
    pid_t tid;
    struct stack_snapshot calibration;
    int calibration_result;
    int baseline_result;
    int timer_fd;
    long wait_return;
    int wait_errno;
    long select_return;
    int select_errno;
    uint64_t select_read_words[5];
    uint64_t second_parent_value;
    uint64_t second_right_value;
    uint64_t second_left_value;
    uint64_t second_fdset;
    int second_calibration_result;
    int second_baseline_result;
    long second_select_return;
    int second_select_errno;
    uint64_t second_select_read_words[5];
    uint64_t third_parent_value;
    uint64_t third_right_value;
    uint64_t third_left_value;
    uint64_t third_fdset;
    int third_calibration_result;
    int third_baseline_result;
    long third_select_return;
    int third_select_errno;
    uint64_t third_select_read_words[5];
    long post_cleanup_unlock_return;
    int post_cleanup_unlock_errno;
};

/* Offline object only: no caller or executable is linked in this directory. */
void *w_reuse_thread(void *opaque);

#endif
