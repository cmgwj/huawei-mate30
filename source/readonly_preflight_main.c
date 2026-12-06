/*
 * Exact-target current-boot evidence collector.
 *
 * The linked entry stops before all exploit mutations.  The dedicated build
 * uses function/data sections plus --gc-sections so the full-chain entry and
 * carrier/write path are absent from the resulting device artifact.
 */
#include "final_chain.h"

int main(void) {
    return tas305_final_chain_readonly_preflight();
}
