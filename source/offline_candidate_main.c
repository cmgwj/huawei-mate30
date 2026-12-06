/*
 * TAS-AL00 103.0.0.305 GhostLock OFFLINE CANDIDATE.
 *
 * This entry point is deliberately non-executing.  It exists so the reviewed
 * port can be compiled and inspected as one static AArch64 ELF while keeping
 * the default artifact fail-closed.  The separately named device-candidate
 * build substitutes device_candidate_main.c; arguments or environment
 * variables can never arm this offline binary.
 */
#include "target.h"

#include <stdio.h>

int main(void) {
    puts("TAS305 GhostLock OFFLINE CANDIDATE");
    puts("execution disabled: local static-build artifact only");
    puts("target: " TAS305_BUILD);
    return 125;
}
