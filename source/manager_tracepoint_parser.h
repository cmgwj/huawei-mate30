#ifndef TAS305_MANAGER_TRACEPOINT_PARSER_H
#define TAS305_MANAGER_TRACEPOINT_PARSER_H

#include <stddef.h>
#include <stdint.h>

#define MTW_MAX_CPUS 256U
#define MTW_MAX_FILENAME 512U
#define MTW_MAX_RAW_SIZE 65535U

enum mtw_event_kind {
    MTW_EVENT_FORK = 1,
    MTW_EVENT_EXEC = 2,
    MTW_EVENT_EXIT = 3,
    MTW_EVENT_CPUHP_ENTER_GUARD = 4,
    MTW_EVENT_CPUHP_MULTI_GUARD = 5,
};

enum mtw_record_result {
    MTW_RECORD_MALFORMED = -1,
    MTW_RECORD_SAMPLE = 1,
    MTW_RECORD_LOST = 2,
    MTW_RECORD_THROTTLE = 3,
};

struct mtw_field {
    uint16_t offset;
    uint16_t size;
    uint8_t is_signed;
    uint8_t is_data_loc;
};

struct mtw_layout {
    enum mtw_event_kind kind;
    uint32_t event_id;
    uint16_t raw_min_size;
    struct mtw_field common_type;
    struct mtw_field pid_a;
    struct mtw_field pid_b;
    struct mtw_field text;
};

struct mtw_sample {
    enum mtw_event_kind kind;
    uint32_t sample_pid;
    uint32_t sample_tid;
    uint64_t time_ns;
    uint32_t cpu;
    int32_t pid_a;
    int32_t pid_b;
    uint16_t filename_length;
    unsigned char filename[MTW_MAX_FILENAME];
};

struct mtw_birth_set {
    int32_t *pids;
    size_t capacity;
    size_t used;
};

int mtw_parse_cpu_list(const char *text, size_t length, uint16_t *cpus,
                       size_t capacity, size_t *count_out);

int mtw_parse_trace_format(enum mtw_event_kind kind, uint32_t event_id,
                           const char *text, size_t length,
                           struct mtw_layout *layout);

int mtw_parse_perf_record(const struct mtw_layout *layout,
                          uint32_t expected_cpu,
                          const unsigned char *record, size_t record_size,
                          struct mtw_sample *sample);

int mtw_birth_set_add(struct mtw_birth_set *set, int32_t pid);

#endif
