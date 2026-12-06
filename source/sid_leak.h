#ifndef TAS305_SID_LEAK_H
#define TAS305_SID_LEAK_H

#include <stdint.h>

int resolve_policy_sid(const char *context, uint32_t *sid_out);

#endif
