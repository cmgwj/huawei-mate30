#ifndef TAS305_MEMSTART_CAPTURE_H
#define TAS305_MEMSTART_CAPTURE_H

#include <stdint.h>

/* Read-only perf witness for the exact .305 vvar_fault implementation.
 * The routine runs two independent phases.  Each phase must observe both the
 * raw memstart_addr load and the following shifted/negated form, and all four
 * reconstructions must agree. */
struct memstart_capture_result {
    uint64_t memstart_addr;
    unsigned raw_votes[2];
    unsigned derived_votes[2];
    unsigned samples[2];
    unsigned kernel_samples[2];
    unsigned faults[2];
    unsigned lost[2];
    unsigned malformed[2];
    unsigned throttled[2];
};

int capture_memstart_addr(struct memstart_capture_result *out);

#endif
