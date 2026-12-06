#ifndef TASKCRED_RING_TAIL_H
#define TASKCRED_RING_TAIL_H

#include <stdint.h>

/* Call after parsing all complete headers. A remaining fragment is corrupt. */
static inline void reject_partial_tail(uint64_t head,uint64_t *tail,
                                       unsigned *malformed) {
    if (*tail<head) {
        ++*malformed;
        *tail=head;
    }
}

#endif
