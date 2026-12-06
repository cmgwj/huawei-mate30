#ifndef TAS305_PERF_LEAK_H
#define TAS305_PERF_LEAK_H

#include <stdint.h>

struct ashmem_perf_leak {
    uint64_t text_base;
    uint64_t file;
    uint64_t area;
    uint64_t fake_fops;
    unsigned samples;
    unsigned function_samples;
    unsigned binding_votes;
    unsigned lost;
    unsigned malformed;
};

int leak_ashmem_area_and_text(int ashmem_fd, struct ashmem_perf_leak *out);

#endif
