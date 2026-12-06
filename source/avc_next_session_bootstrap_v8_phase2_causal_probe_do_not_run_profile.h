#ifndef AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE2_CAUSAL_PROBE_DO_NOT_RUN_PROFILE_H
#define AVC_NEXT_SESSION_BOOTSTRAP_V8_PHASE2_CAUSAL_PROBE_DO_NOT_RUN_PROFILE_H

/* This profile exists only to retain and compile every live-shaped branch.
 * Both authorization words are zero, and the boot ID is deliberately
 * impossible for an accepted device profile. */
#define PHASE2_PROBE_FORCE_COMPILE_LIVE_SHAPE 1
#define PHASE2_PROBE_LIVE_PROFILE 0
#define PHASE2_PROBE_REVIEWED_CAUSAL_RECEIPT 0
#define PHASE2_PROBE_EXPECTED_BOOT_ID \
    "<BOOT_ID>"

#endif
