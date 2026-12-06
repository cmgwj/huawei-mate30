/*
 * Explicit device-test entry for the exact TAS-AL00 103.0.0.305C00 port.
 *
 * This file is intentionally excluded from build_offline_candidate.ps1.
 * The resulting device candidate is a runnable research payload: invoking it
 * calls the reviewed exact-target gate and full chain.  Building this file is
 * not evidence that the chain has run or succeeded on a device.
 */
#include "final_chain.h"

int main(void) {
    return tas305_final_chain_entry();
}
