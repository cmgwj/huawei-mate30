#include "manager_tracepoint_parser.h"

#define MTW_PERF_RECORD_LOST 2U
#define MTW_PERF_RECORD_THROTTLE 5U
#define MTW_PERF_RECORD_UNTHROTTLE 6U
#define MTW_PERF_RECORD_SAMPLE 9U
#define MTW_PERF_RECORD_LOST_SAMPLES 13U
#define MTW_PERF_RECORD_MISC_CPUMODE_MASK 7U
#define MTW_PERF_RECORD_MISC_KERNEL 1U

struct mtw_perf_header {
    uint32_t type;
    uint16_t misc;
    uint16_t size;
};

static uint16_t load_u16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t load_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t load_u64(const unsigned char *p) {
    return (uint64_t)load_u32(p) | ((uint64_t)load_u32(p + 4U) << 32U);
}

static int ascii_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r';
}

static int span_equal(const char *a, size_t a_length, const char *b) {
    size_t i = 0U;
    while (b[i]) {
        if (i >= a_length || a[i] != b[i]) return 0;
        ++i;
    }
    return i == a_length;
}

static int span_contains(const char *text, size_t length, const char *needle) {
    size_t needle_length = 0U;
    while (needle[needle_length]) ++needle_length;
    if (!needle_length || needle_length > length) return 0;
    for (size_t i = 0U; i + needle_length <= length; ++i) {
        size_t j = 0U;
        while (j < needle_length && text[i + j] == needle[j]) ++j;
        if (j == needle_length) return 1;
    }
    return 0;
}

static int parse_decimal_span(const char *text, size_t length,
                              uint32_t *value_out) {
    if (!length || !value_out) return -1;
    uint32_t value = 0U;
    for (size_t i = 0U; i < length; ++i) {
        unsigned digit = (unsigned char)text[i] - (unsigned char)'0';
        if (digit > 9U || value > (UINT32_MAX - digit) / 10U) return -1;
        value = value * 10U + digit;
    }
    *value_out = value;
    return 0;
}

static int parse_key_value(const char *line, size_t length, const char *key,
                           uint32_t *value_out) {
    size_t key_length = 0U;
    while (key[key_length]) ++key_length;
    unsigned matches = 0U;
    uint32_t value = 0U;
    for (size_t i = 0U; i + key_length <= length; ++i) {
        size_t j = 0U;
        while (j < key_length && line[i + j] == key[j]) ++j;
        if (j != key_length) continue;
        size_t start = i + key_length;
        size_t end = start;
        while (end < length && line[end] >= '0' && line[end] <= '9') ++end;
        if (end == start || parse_decimal_span(line + start, end - start,
                                                &value))
            return -1;
        ++matches;
        i = end;
    }
    if (matches != 1U) return -1;
    *value_out = value;
    return 0;
}

static int declaration_has_name(const char *declaration, size_t length,
                                const char *name) {
    size_t name_length = 0U;
    while (name[name_length]) ++name_length;
    for (size_t i = 0U; i + name_length <= length; ++i) {
        size_t j = 0U;
        while (j < name_length && declaration[i + j] == name[j]) ++j;
        if (j != name_length) continue;
        char before = i ? declaration[i - 1U] : ' ';
        char after = i + name_length < length
                         ? declaration[i + name_length]
                         : ' ';
        int before_ok = ascii_space(before) || before == '*' || before == ']';
        int after_ok = ascii_space(after) || after == '[' || after == ';';
        if (before_ok && after_ok) return 1;
    }
    return 0;
}

static int parse_field(const char *text, size_t length, const char *name,
                       struct mtw_field *field) {
    unsigned matches = 0U;
    struct mtw_field found = {0};
    size_t at = 0U;
    while (at < length) {
        size_t end = at;
        while (end < length && text[end] != '\n') ++end;
        const char *line = text + at;
        size_t line_length = end - at;
        size_t declaration_end = 0U;
        while (declaration_end < line_length && line[declaration_end] != ';')
            ++declaration_end;
        if (declaration_end < line_length &&
            span_contains(line, declaration_end, "field:") &&
            declaration_has_name(line, declaration_end, name)) {
            uint32_t offset = 0U, size = 0U, signedness = 0U;
            if (parse_key_value(line, line_length, "offset:", &offset) ||
                parse_key_value(line, line_length, "size:", &size) ||
                parse_key_value(line, line_length, "signed:", &signedness) ||
                offset > UINT16_MAX || !size || size > UINT16_MAX ||
                offset + size > MTW_MAX_RAW_SIZE || signedness > 1U)
                return -1;
            found.offset = (uint16_t)offset;
            found.size = (uint16_t)size;
            found.is_signed = (uint8_t)signedness;
            found.is_data_loc = (uint8_t)span_contains(
                line, declaration_end, "__data_loc");
            ++matches;
        }
        at = end < length ? end + 1U : end;
    }
    if (matches != 1U) return -1;
    *field = found;
    return 0;
}

static int parse_header_identity(const char *text, size_t length,
                                 enum mtw_event_kind kind,
                                 uint32_t expected_id) {
    const char *expected_name = NULL;
    if (kind == MTW_EVENT_FORK)
        expected_name = "sched_process_fork";
    else if (kind == MTW_EVENT_EXEC)
        expected_name = "sched_process_exec";
    else if (kind == MTW_EVENT_EXIT)
        expected_name = "sched_process_exit";
    else if (kind == MTW_EVENT_CPUHP_ENTER_GUARD)
        expected_name = "cpuhp_enter";
    else if (kind == MTW_EVENT_CPUHP_MULTI_GUARD)
        expected_name = "cpuhp_multi_enter";
    else
        return -1;
    unsigned name_matches = 0U, id_matches = 0U;
    size_t at = 0U;
    while (at < length) {
        size_t end = at;
        while (end < length && text[end] != '\n') ++end;
        size_t begin = at;
        while (begin < end && ascii_space(text[begin])) ++begin;
        size_t line_end = end;
        while (line_end > begin && ascii_space(text[line_end - 1U])) --line_end;
        const char *line = text + begin;
        size_t line_length = line_end - begin;
        if (line_length > 5U && span_equal(line, 5U, "name:")) {
            size_t value = 5U;
            while (value < line_length && ascii_space(line[value])) ++value;
            if (!span_equal(line + value, line_length - value, expected_name))
                return -1;
            ++name_matches;
        } else if (line_length > 3U && span_equal(line, 3U, "ID:")) {
            size_t value = 3U;
            while (value < line_length && ascii_space(line[value])) ++value;
            uint32_t parsed = 0U;
            if (parse_decimal_span(line + value, line_length - value,
                                   &parsed) ||
                parsed != expected_id)
                return -1;
            ++id_matches;
        }
        at = end < length ? end + 1U : end;
    }
    return name_matches == 1U && id_matches == 1U ? 0 : -1;
}

static uint16_t field_end(const struct mtw_field *field) {
    return (uint16_t)(field->offset + field->size);
}

static int fields_overlap(const struct mtw_field *a, const struct mtw_field *b) {
    return a->offset < field_end(b) && b->offset < field_end(a);
}

int mtw_parse_cpu_list(const char *text, size_t length, uint16_t *cpus,
                       size_t capacity, size_t *count_out) {
    if (!text || !length || !cpus || !capacity || !count_out) return -1;
    size_t at = 0U, count = 0U;
    uint32_t previous = UINT32_MAX;
    while (at < length && ascii_space(text[at])) ++at;
    while (at < length) {
        size_t start = at;
        while (at < length && text[at] >= '0' && text[at] <= '9') ++at;
        uint32_t first = 0U;
        if (at == start || parse_decimal_span(text + start, at - start, &first))
            return -1;
        uint32_t last = first;
        if (at < length && text[at] == '-') {
            ++at;
            start = at;
            while (at < length && text[at] >= '0' && text[at] <= '9') ++at;
            if (at == start ||
                parse_decimal_span(text + start, at - start, &last) ||
                last < first)
                return -1;
        }
        for (uint32_t cpu = first;; ++cpu) {
            if (cpu > UINT16_MAX || count >= capacity ||
                (previous != UINT32_MAX && cpu <= previous))
                return -1;
            cpus[count++] = (uint16_t)cpu;
            previous = cpu;
            if (cpu == last) break;
        }
        if (at == length) break;
        if (text[at] == ',') {
            ++at;
            if (at == length) return -1;
            continue;
        }
        while (at < length && ascii_space(text[at])) ++at;
        if (at != length && text[at] != '\n') return -1;
        while (at < length && (ascii_space(text[at]) || text[at] == '\n'))
            ++at;
        if (at != length) return -1;
    }
    if (!count) return -1;
    *count_out = count;
    return 0;
}

int mtw_parse_trace_format(enum mtw_event_kind kind, uint32_t event_id,
                           const char *text, size_t length,
                           struct mtw_layout *layout) {
    if (!text || !length || !layout || !event_id || event_id > UINT16_MAX ||
        (kind != MTW_EVENT_FORK && kind != MTW_EVENT_EXEC &&
         kind != MTW_EVENT_EXIT && kind != MTW_EVENT_CPUHP_ENTER_GUARD &&
         kind != MTW_EVENT_CPUHP_MULTI_GUARD))
        return -1;
    struct mtw_layout out = {0};
    out.kind = kind;
    out.event_id = event_id;
    if (parse_header_identity(text, length, kind, event_id) ||
        parse_field(text, length, "common_type", &out.common_type) ||
        out.common_type.offset != 0U || out.common_type.size != 2U ||
        out.common_type.is_signed || out.common_type.is_data_loc)
        return -1;
    if (kind == MTW_EVENT_CPUHP_ENTER_GUARD ||
        kind == MTW_EVENT_CPUHP_MULTI_GUARD) {
        out.raw_min_size = field_end(&out.common_type);
        *layout = out;
        return 0;
    }
    if (kind == MTW_EVENT_FORK) {
        if (parse_field(text, length, "parent_pid", &out.pid_a) ||
            parse_field(text, length, "child_pid", &out.pid_b) ||
            out.pid_a.size != 4U || !out.pid_a.is_signed ||
            out.pid_a.is_data_loc || out.pid_b.size != 4U ||
            !out.pid_b.is_signed || out.pid_b.is_data_loc)
            return -1;
        if (fields_overlap(&out.common_type, &out.pid_a) ||
            fields_overlap(&out.common_type, &out.pid_b) ||
            fields_overlap(&out.pid_a, &out.pid_b))
            return -1;
    } else if (kind == MTW_EVENT_EXEC) {
        if (parse_field(text, length, "pid", &out.pid_a) ||
            parse_field(text, length, "old_pid", &out.pid_b) ||
            parse_field(text, length, "filename", &out.text) ||
            out.pid_a.size != 4U || !out.pid_a.is_signed ||
            out.pid_a.is_data_loc || out.pid_b.size != 4U ||
            !out.pid_b.is_signed || out.pid_b.is_data_loc ||
            out.text.size != 4U || !out.text.is_data_loc)
            return -1;
        if (fields_overlap(&out.common_type, &out.pid_a) ||
            fields_overlap(&out.common_type, &out.pid_b) ||
            fields_overlap(&out.common_type, &out.text) ||
            fields_overlap(&out.pid_a, &out.pid_b) ||
            fields_overlap(&out.pid_a, &out.text) ||
            fields_overlap(&out.pid_b, &out.text))
            return -1;
    } else {
        if (parse_field(text, length, "pid", &out.pid_a) ||
            parse_field(text, length, "comm", &out.text) ||
            out.pid_a.size != 4U || !out.pid_a.is_signed ||
            out.pid_a.is_data_loc || !out.text.size ||
            out.text.size > 64U || out.text.is_data_loc)
            return -1;
        if (fields_overlap(&out.common_type, &out.pid_a) ||
            fields_overlap(&out.common_type, &out.text) ||
            fields_overlap(&out.pid_a, &out.text))
            return -1;
    }
    uint16_t minimum = field_end(&out.common_type);
    if (field_end(&out.pid_a) > minimum) minimum = field_end(&out.pid_a);
    if (kind != MTW_EVENT_EXIT && field_end(&out.pid_b) > minimum)
        minimum = field_end(&out.pid_b);
    if (field_end(&out.text) > minimum) minimum = field_end(&out.text);
    out.raw_min_size = minimum;
    *layout = out;
    return 0;
}

static int32_t load_i32_field(const unsigned char *raw,
                              const struct mtw_field *field) {
    return (int32_t)load_u32(raw + field->offset);
}

int mtw_parse_perf_record(const struct mtw_layout *layout,
                          uint32_t expected_cpu,
                          const unsigned char *record, size_t record_size,
                          struct mtw_sample *sample) {
    if (!layout || !record || record_size < sizeof(struct mtw_perf_header))
        return MTW_RECORD_MALFORMED;
    uint32_t type = load_u32(record);
    uint16_t misc = load_u16(record + 4U);
    uint16_t encoded_size = load_u16(record + 6U);
    if (encoded_size != record_size || encoded_size < 8U)
        return MTW_RECORD_MALFORMED;
    if (type == MTW_PERF_RECORD_LOST ||
        type == MTW_PERF_RECORD_LOST_SAMPLES)
        return MTW_RECORD_LOST;
    if (type == MTW_PERF_RECORD_THROTTLE ||
        type == MTW_PERF_RECORD_UNTHROTTLE)
        return MTW_RECORD_THROTTLE;
    if (type != MTW_PERF_RECORD_SAMPLE || !sample || record_size < 36U ||
        (misc & MTW_PERF_RECORD_MISC_CPUMODE_MASK) !=
            MTW_PERF_RECORD_MISC_KERNEL)
        return MTW_RECORD_MALFORMED;

    uint32_t sample_pid = load_u32(record + 8U);
    uint32_t sample_tid = load_u32(record + 12U);
    uint64_t time_ns = load_u64(record + 16U);
    uint32_t cpu = load_u32(record + 24U);
    uint32_t reserved = load_u32(record + 28U);
    uint32_t raw_size = load_u32(record + 32U);
    size_t unpadded = 36U + (size_t)raw_size;
    size_t padded = (unpadded + 7U) & ~(size_t)7U;
    if (!time_ns || cpu != expected_cpu || reserved ||
        raw_size < layout->raw_min_size ||
        raw_size > MTW_MAX_RAW_SIZE || padded != record_size)
        return MTW_RECORD_MALFORMED;
    const unsigned char *raw = record + 36U;
    if (load_u16(raw + layout->common_type.offset) != layout->event_id)
        return MTW_RECORD_MALFORMED;

    struct mtw_sample out = {0};
    out.kind = layout->kind;
    out.sample_pid = sample_pid;
    out.sample_tid = sample_tid;
    out.time_ns = time_ns;
    out.cpu = cpu;
    if (layout->kind == MTW_EVENT_CPUHP_ENTER_GUARD ||
        layout->kind == MTW_EVENT_CPUHP_MULTI_GUARD) {
        *sample = out;
        return MTW_RECORD_SAMPLE;
    }
    if (!sample_pid || !sample_tid) return MTW_RECORD_MALFORMED;
    out.pid_a = load_i32_field(raw, &layout->pid_a);
    if (out.pid_a <= 0) return MTW_RECORD_MALFORMED;
    if (layout->kind != MTW_EVENT_EXIT) {
        out.pid_b = load_i32_field(raw, &layout->pid_b);
        if (out.pid_b <= 0) return MTW_RECORD_MALFORMED;
    }
    if (layout->kind == MTW_EVENT_FORK) {
        if ((uint32_t)out.pid_a != sample_tid) return MTW_RECORD_MALFORMED;
    } else if ((uint32_t)out.pid_a != sample_tid) {
        return MTW_RECORD_MALFORMED;
    }
    if (layout->kind == MTW_EVENT_EXEC) {
        uint32_t locator = load_u32(raw + layout->text.offset);
        uint32_t string_offset = locator & 0xffffU;
        uint32_t string_size = locator >> 16U;
        if (!string_size || string_size > MTW_MAX_FILENAME ||
            string_offset < layout->raw_min_size ||
            string_offset > raw_size || string_size > raw_size - string_offset)
            return MTW_RECORD_MALFORMED;
        const unsigned char *name = raw + string_offset;
        if (name[string_size - 1U] != 0U) return MTW_RECORD_MALFORMED;
        for (uint32_t i = 0U; i + 1U < string_size; ++i) {
            if (!name[i]) return MTW_RECORD_MALFORMED;
            out.filename[i] = name[i];
        }
        out.filename_length = (uint16_t)(string_size - 1U);
    }
    *sample = out;
    return MTW_RECORD_SAMPLE;
}

int mtw_birth_set_add(struct mtw_birth_set *set, int32_t pid) {
    if (!set || !set->pids || !set->capacity || pid <= 0) return -1;
    for (size_t i = 0U; i < set->used; ++i) {
        if (set->pids[i] == pid) return 1;
    }
    if (set->used >= set->capacity) return -1;
    set->pids[set->used++] = pid;
    return 0;
}
