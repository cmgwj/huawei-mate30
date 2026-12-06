#include "mount_namespace_receipt.h"

struct span {
    const char *text;
    size_t length;
};

static size_t text_length(const char *text) {
    size_t length = 0U;
    if (!text) return 0U;
    while (text[length]) ++length;
    return length;
}

static int ascii_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static int span_equal_text(struct span value, const char *expected) {
    size_t length = text_length(expected);
    if (value.length != length) return 0;
    for (size_t i = 0U; i < length; ++i) {
        if (value.text[i] != expected[i]) return 0;
    }
    return 1;
}

static int string_equal(const char *a, const char *b) {
    size_t i = 0U;
    if (!a || !b) return 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        ++i;
    }
    return a[i] == b[i];
}

static int terminated_within(const char *text, size_t capacity) {
    if (!text || !capacity) return 0;
    for (size_t i = 0U; i < capacity; ++i) {
        if (!text[i]) return 1;
    }
    return 0;
}

static int mount_struct_valid(const struct mnr_mountinfo *mount) {
    return mount && mount->mount_id && mount->parent_id &&
           terminated_within(mount->root, sizeof(mount->root)) &&
           terminated_within(mount->mount_point,
                             sizeof(mount->mount_point)) &&
           terminated_within(mount->mount_options,
                             sizeof(mount->mount_options)) &&
           terminated_within(mount->fs_type, sizeof(mount->fs_type)) &&
           terminated_within(mount->mount_source,
                             sizeof(mount->mount_source)) &&
           terminated_within(mount->super_options,
                             sizeof(mount->super_options)) &&
           mount->root[0] == '/' && mount->mount_point[0] == '/';
}

static int string_copy_span(char *out, size_t capacity, struct span value) {
    if (!out || !capacity || value.length >= capacity) return -1;
    for (size_t i = 0U; i < value.length; ++i) out[i] = value.text[i];
    out[value.length] = 0;
    return 0;
}

static int parse_u64_span(struct span value, uint64_t *out) {
    uint64_t parsed = 0U;
    if (!value.length || !out) return -1;
    for (size_t i = 0U; i < value.length; ++i) {
        unsigned digit = (unsigned char)value.text[i] - (unsigned char)'0';
        if (digit > 9U || parsed > (UINT64_MAX - digit) / 10U) return -1;
        parsed = parsed * 10U + digit;
    }
    *out = parsed;
    return 0;
}

static int parse_u32_span(struct span value, uint32_t *out) {
    uint64_t parsed = 0U;
    if (parse_u64_span(value, &parsed) || parsed > UINT32_MAX) return -1;
    *out = (uint32_t)parsed;
    return 0;
}

static int split_words(const char *text, size_t length, struct span *words,
                       size_t capacity, size_t *count_out) {
    size_t at = 0U, count = 0U;
    if (!text || !words || !capacity || !count_out) return -1;
    while (at < length) {
        while (at < length && (text[at] == ' ' || text[at] == '\t')) ++at;
        if (at == length) break;
        size_t start = at;
        while (at < length && text[at] != ' ' && text[at] != '\t') ++at;
        if (count >= capacity) return -1;
        words[count].text = text + start;
        words[count].length = at - start;
        ++count;
    }
    *count_out = count;
    return 0;
}

static int parse_device(struct span value, uint32_t *major_out,
                        uint32_t *minor_out) {
    size_t colon = 0U;
    while (colon < value.length && value.text[colon] != ':') ++colon;
    if (!colon || colon + 1U >= value.length) return -1;
    for (size_t i = colon + 1U; i < value.length; ++i) {
        if (value.text[i] == ':') return -1;
    }
    struct span major = {value.text, colon};
    struct span minor = {value.text + colon + 1U,
                         value.length - colon - 1U};
    return parse_u32_span(major, major_out) ||
                   parse_u32_span(minor, minor_out)
               ? -1
               : 0;
}

static int octal_digit(char ch) { return ch >= '0' && ch <= '7'; }

static int decode_mount_field(struct span value, char *out, size_t capacity) {
    size_t used = 0U;
    if (!out || !capacity) return -1;
    for (size_t i = 0U; i < value.length; ++i) {
        unsigned char ch = (unsigned char)value.text[i];
        if (ch == '\\') {
            if (i + 3U >= value.length || !octal_digit(value.text[i + 1U]) ||
                !octal_digit(value.text[i + 2U]) ||
                !octal_digit(value.text[i + 3U]))
                return -1;
            unsigned decoded =
                ((unsigned)(value.text[i + 1U] - '0') << 6U) |
                ((unsigned)(value.text[i + 2U] - '0') << 3U) |
                (unsigned)(value.text[i + 3U] - '0');
            if (decoded != 040U && decoded != 011U && decoded != 012U &&
                decoded != 0134U)
                return -1;
            ch = (unsigned char)decoded;
            i += 3U;
        }
        if (!ch || used + 1U >= capacity) return -1;
        out[used++] = (char)ch;
    }
    out[used] = 0;
    return 0;
}

static int parse_optional_id(struct span value, const char *prefix,
                             uint64_t *id_out) {
    size_t prefix_length = text_length(prefix);
    if (value.length <= prefix_length) return 0;
    for (size_t i = 0U; i < prefix_length; ++i) {
        if (value.text[i] != prefix[i]) return 0;
    }
    struct span number = {value.text + prefix_length,
                          value.length - prefix_length};
    return parse_u64_span(number, id_out) ? -1 : 1;
}

int mnr_parse_ns_inode(const char *text, size_t length, uint64_t *inode_out) {
    size_t begin = 0U, end = length;
    if (!text || !inode_out) return -1;
    while (begin < end && ascii_space(text[begin])) ++begin;
    while (end > begin && ascii_space(text[end - 1U])) --end;
    static const char prefix[] = "mnt:[";
    if (end - begin < sizeof(prefix) + 1U || text[end - 1U] != ']') return -1;
    for (size_t i = 0U; i < sizeof(prefix) - 1U; ++i) {
        if (text[begin + i] != prefix[i]) return -1;
    }
    struct span number = {text + begin + sizeof(prefix) - 1U,
                          end - begin - sizeof(prefix)};
    uint64_t inode = 0U;
    if (parse_u64_span(number, &inode) || !inode) return -1;
    *inode_out = inode;
    return 0;
}

static int numeric_token(struct span value, int allow_sign) {
    size_t at = 0U;
    if (!value.length) return 0;
    if (allow_sign && (value.text[0] == '-' || value.text[0] == '+')) {
        at = 1U;
        if (at == value.length) return 0;
    }
    for (; at < value.length; ++at) {
        if (value.text[at] < '0' || value.text[at] > '9') return 0;
    }
    return 1;
}

int mnr_parse_proc_stat_starttime(const char *text, size_t length,
                                  uint32_t expected_pid,
                                  uint64_t *starttime_out) {
    if (!text || !length || !expected_pid || !starttime_out) return -1;
    size_t first_space = 0U;
    while (first_space < length && text[first_space] != ' ') ++first_space;
    struct span pid_span = {text, first_space};
    uint32_t pid = 0U;
    if (first_space == length || parse_u32_span(pid_span, &pid) ||
        pid != expected_pid || first_space + 2U >= length ||
        text[first_space + 1U] != '(')
        return -1;
    size_t close = length;
    while (close > first_space + 1U) {
        --close;
        if (text[close] == ')') break;
    }
    if (close <= first_space + 1U || close + 3U >= length ||
        text[close + 1U] != ' ')
        return -1;
    struct span fields[64];
    size_t count = 0U;
    size_t tail_length = length - close - 2U;
    while (tail_length && ascii_space(text[close + 1U + tail_length]))
        --tail_length;
    if (split_words(text + close + 2U, tail_length, fields,
                    sizeof(fields) / sizeof(fields[0]), &count) ||
        count < 20U || fields[0].length != 1U)
        return -1;
    for (size_t i = 1U; i < 19U; ++i) {
        if (!numeric_token(fields[i], 1)) return -1;
    }
    uint64_t starttime = 0U;
    if (parse_u64_span(fields[19], &starttime) || !starttime) return -1;
    *starttime_out = starttime;
    return 0;
}

static int parse_four_ids(struct span value, uint32_t ids[4]) {
    struct span fields[5];
    size_t count = 0U;
    if (split_words(value.text, value.length, fields, 5U, &count) || count != 4U)
        return -1;
    for (size_t i = 0U; i < 4U; ++i) {
        if (parse_u32_span(fields[i], &ids[i])) return -1;
    }
    return 0;
}

int mnr_parse_status_ids(const char *text, size_t length,
                         struct mnr_ids *ids_out) {
    unsigned uid_matches = 0U, gid_matches = 0U;
    struct mnr_ids ids = {{0U}, {0U}};
    if (!text || !length || !ids_out) return -1;
    size_t at = 0U;
    while (at < length) {
        size_t end = at;
        while (end < length && text[end] != '\n') ++end;
        size_t trimmed = end;
        if (trimmed > at && text[trimmed - 1U] == '\r') --trimmed;
        struct span line = {text + at, trimmed - at};
        if (line.length >= 4U && line.text[0] == 'U' && line.text[1] == 'i' &&
            line.text[2] == 'd' && line.text[3] == ':') {
            struct span value = {line.text + 4U, line.length - 4U};
            if (++uid_matches != 1U || parse_four_ids(value, ids.uid)) return -1;
        } else if (line.length >= 4U && line.text[0] == 'G' &&
                   line.text[1] == 'i' && line.text[2] == 'd' &&
                   line.text[3] == ':') {
            struct span value = {line.text + 4U, line.length - 4U};
            if (++gid_matches != 1U || parse_four_ids(value, ids.gid)) return -1;
        }
        at = end < length ? end + 1U : end;
    }
    if (uid_matches != 1U || gid_matches != 1U) return -1;
    *ids_out = ids;
    return 0;
}

int mnr_parse_context(const char *text, size_t length, char *context_out,
                      size_t capacity) {
    size_t begin = 0U, end = length, colons = 0U;
    if (!text || !context_out || !capacity) return -1;
    while (begin < end && (text[begin] == ' ' || text[begin] == '\t')) ++begin;
    while (end > begin && ascii_space(text[end - 1U])) --end;
    if (end == begin || end - begin >= capacity) return -1;
    for (size_t i = begin; i < end; ++i) {
        if (ascii_space(text[i]) || text[i] == 0) return -1;
        if (text[i] == ':') ++colons;
        context_out[i - begin] = text[i];
    }
    context_out[end - begin] = 0;
    return colons >= 3U ? 0 : -1;
}

int mnr_parse_mountinfo_line(const char *line, size_t length,
                             struct mnr_mountinfo *mount_out) {
    struct span words[64];
    size_t count = 0U, separator = 0U;
    struct mnr_mountinfo out = {0};
    if (!line || !length || !mount_out ||
        split_words(line, length, words, 64U, &count) || count < 10U)
        return -1;
    for (size_t i = 6U; i < count; ++i) {
        if (span_equal_text(words[i], "-")) {
            if (separator) return -1;
            separator = i;
        }
    }
    if (separator < 6U || separator + 4U != count ||
        parse_u64_span(words[0], &out.mount_id) || !out.mount_id ||
        parse_u64_span(words[1], &out.parent_id) || !out.parent_id ||
        parse_device(words[2], &out.major, &out.minor) ||
        decode_mount_field(words[3], out.root, sizeof(out.root)) ||
        decode_mount_field(words[4], out.mount_point, sizeof(out.mount_point)) ||
        string_copy_span(out.mount_options, sizeof(out.mount_options), words[5]) ||
        string_copy_span(out.fs_type, sizeof(out.fs_type), words[separator + 1U]) ||
        decode_mount_field(words[separator + 2U], out.mount_source,
                           sizeof(out.mount_source)) ||
        string_copy_span(out.super_options, sizeof(out.super_options),
                         words[separator + 3U]))
        return -1;
    for (size_t i = 6U; i < separator; ++i) {
        uint64_t id = 0U;
        int parsed = parse_optional_id(words[i], "shared:", &id);
        if (parsed < 0 || (parsed > 0 && (out.has_shared || !id))) return -1;
        if (parsed > 0) {
            out.has_shared = 1U;
            out.shared_id = id;
            continue;
        }
        parsed = parse_optional_id(words[i], "master:", &id);
        if (parsed < 0 || (parsed > 0 && (out.has_master || !id))) return -1;
        if (parsed > 0) {
            out.has_master = 1U;
            out.master_id = id;
            continue;
        }
        parsed = parse_optional_id(words[i], "propagate_from:", &id);
        if (parsed < 0 ||
            (parsed > 0 && (out.has_propagate_from || !id)))
            return -1;
        if (parsed > 0) {
            out.has_propagate_from = 1U;
            out.propagate_from_id = id;
            continue;
        }
        if (span_equal_text(words[i], "unbindable")) {
            if (out.unbindable) return -1;
            out.unbindable = 1U;
            continue;
        }
        if (out.unknown_optional_fields == UINT8_MAX) return -1;
        ++out.unknown_optional_fields;
    }
    if (out.root[0] != '/' || out.mount_point[0] != '/') return -1;
    *mount_out = out;
    return 0;
}

static int path_is_prefix(const char *mount_point, const char *path) {
    size_t mount_length = text_length(mount_point);
    size_t path_length = text_length(path);
    if (!mount_length || !path_length || mount_point[0] != '/' || path[0] != '/' ||
        mount_length > path_length)
        return 0;
    for (size_t i = 0U; i < mount_length; ++i) {
        if (mount_point[i] != path[i]) return 0;
    }
    if (mount_length == 1U) return 1;
    return mount_length == path_length || path[mount_length] == '/';
}

static int walk_mountinfo(const char *text, size_t length, const char *path,
                          int covering, struct mnr_mountinfo *mount_out) {
    unsigned matches = 0U;
    size_t best_length = 0U, at = 0U;
    struct mnr_mountinfo best = {0};
    if (!text || !length || !path || !mount_out || path[0] != '/') return -1;
    while (at < length) {
        size_t end = at;
        while (end < length && text[end] != '\n') ++end;
        size_t trimmed = end;
        if (trimmed > at && text[trimmed - 1U] == '\r') --trimmed;
        if (trimmed > at) {
            struct mnr_mountinfo current = {0};
            if (mnr_parse_mountinfo_line(text + at, trimmed - at, &current))
                return -1;
            int match = covering ? path_is_prefix(current.mount_point, path)
                                 : string_equal(current.mount_point, path);
            if (match) {
                size_t current_length = text_length(current.mount_point);
                if (!covering || current_length == best_length) {
                    ++matches;
                } else if (current_length > best_length) {
                    matches = 1U;
                }
                if (!covering || current_length >= best_length) {
                    best = current;
                    best_length = current_length;
                }
            }
        }
        at = end < length ? end + 1U : end;
    }
    if (!matches) return 0;
    if (matches != 1U) return -2;
    *mount_out = best;
    return 1;
}

int mnr_find_unique_mount(const char *text, size_t length,
                          const char *mount_point,
                          struct mnr_mountinfo *mount_out) {
    return walk_mountinfo(text, length, mount_point, 0, mount_out);
}

int mnr_find_covering_mount(const char *text, size_t length,
                            const char *path,
                            struct mnr_mountinfo *mount_out) {
    return walk_mountinfo(text, length, path, 1, mount_out);
}

int mnr_find_mount_by_id(const char *text, size_t length, uint64_t mount_id,
                         struct mnr_mountinfo *mount_out) {
    unsigned matches = 0U;
    size_t at = 0U;
    struct mnr_mountinfo found = {0};
    if (!text || !length || !mount_id || !mount_out) return -1;
    while (at < length) {
        size_t end = at;
        while (end < length && text[end] != '\n') ++end;
        size_t trimmed = end;
        if (trimmed > at && text[trimmed - 1U] == '\r') --trimmed;
        if (trimmed > at) {
            struct mnr_mountinfo current = {0};
            if (mnr_parse_mountinfo_line(text + at, trimmed - at, &current))
                return -1;
            if (current.mount_id == mount_id) {
                ++matches;
                found = current;
            }
        }
        at = end < length ? end + 1U : end;
    }
    if (!matches) return 0;
    if (matches != 1U) return -2;
    *mount_out = found;
    return 1;
}

int mnr_option_present(const char *options, const char *option) {
    size_t option_length = text_length(option), at = 0U;
    if (!options || !option_length) return 0;
    while (options[at]) {
        size_t end = at;
        while (options[end] && options[end] != ',') ++end;
        if (end - at == option_length) {
            size_t i = 0U;
            while (i < option_length && options[at + i] == option[i]) ++i;
            if (i == option_length) return 1;
        }
        at = options[end] ? end + 1U : end;
    }
    return 0;
}

static int append_path(char *out, size_t capacity, const char *root,
                       const char *relative) {
    size_t root_length = text_length(root), relative_length = text_length(relative);
    if (!root_length || root[0] != '/' || !relative || relative[0] != '/') return -1;
    size_t used = 0U;
    if (relative_length == 1U) {
        if (root_length >= capacity) return -1;
        for (size_t i = 0U; i <= root_length; ++i) out[i] = root[i];
        return 0;
    }
    if (root_length == 1U) {
        if (relative_length >= capacity) return -1;
        for (size_t i = 0U; i <= relative_length; ++i) out[i] = relative[i];
        return 0;
    }
    if (root_length + relative_length >= capacity) return -1;
    for (size_t i = 0U; i < root_length; ++i) out[used++] = root[i];
    for (size_t i = 0U; i <= relative_length; ++i) out[used++] = relative[i];
    return 0;
}

static int expected_bind_root(const struct mnr_mountinfo *source_mount,
                              const char *source_path, char *out,
                              size_t capacity) {
    size_t mount_length = text_length(source_mount->mount_point);
    if (!path_is_prefix(source_mount->mount_point, source_path)) return -1;
    const char *relative = source_path + mount_length;
    if (mount_length == 1U) --relative;
    if (!*relative) relative = "/";
    if (*relative != '/') return -1;
    return append_path(out, capacity, source_mount->root, relative);
}

int mnr_validate_bind(const struct mnr_mountinfo *source_mount,
                      const char *source_path,
                      const struct mnr_mountinfo *target_mount,
                      const char *target_path) {
    char expected_root[MNR_PATH_MAX] = {0};
    if (!mount_struct_valid(source_mount) ||
        !mount_struct_valid(target_mount) || !source_path || !target_path ||
        !string_equal(target_mount->mount_point, target_path) ||
        expected_bind_root(source_mount, source_path, expected_root,
                           sizeof(expected_root)) ||
        !string_equal(expected_root, target_mount->root) ||
        source_mount->major != target_mount->major ||
        source_mount->minor != target_mount->minor ||
        !string_equal(source_mount->fs_type, target_mount->fs_type) ||
        !string_equal(source_mount->mount_source, target_mount->mount_source))
        return -1;
    return 0;
}

static int context_present(const char context[MNR_CONTEXT_MAX]) {
    size_t colons = 0U;
    if (!context[0]) return 0;
    for (size_t i = 0U; i < MNR_CONTEXT_MAX; ++i) {
        if (!context[i]) return colons >= 3U;
        if (ascii_space(context[i])) return 0;
        if (context[i] == ':') ++colons;
    }
    return 0;
}

static int identity_equal(const struct mnr_path_identity *a,
                          const struct mnr_path_identity *b) {
    return a->present && b->present && a->device == b->device &&
           a->inode == b->inode && a->mode == b->mode &&
           a->uid == b->uid && a->gid == b->gid;
}

static int ids_equal(const struct mnr_ids *a, const struct mnr_ids *b) {
    for (size_t i = 0U; i < 4U; ++i) {
        if (a->uid[i] != b->uid[i] || a->gid[i] != b->gid[i]) return 0;
    }
    return 1;
}

static int propagation_shape_valid(const struct mnr_mountinfo *mount) {
    return !mount->unknown_optional_fields && !mount->unbindable &&
           (!mount->has_propagate_from || mount->has_master);
}

static int route_properties_valid(const struct mnr_mountinfo *source,
                                  const struct mnr_mountinfo *target) {
    return string_equal(source->fs_type, "tmpfs") &&
           string_equal(target->fs_type, "tmpfs") &&
           string_equal(source->mount_source, "tmpfs") &&
           string_equal(target->mount_source, "tmpfs") &&
           mnr_option_present(source->mount_options, "rw") &&
           mnr_option_present(target->mount_options, "rw") &&
           !mnr_option_present(source->mount_options, "ro") &&
           !mnr_option_present(target->mount_options, "ro");
}

static int propagation_route_valid(const struct mnr_mountinfo *source,
                                   const struct mnr_mountinfo *parent,
                                   const struct mnr_mountinfo *target,
                                   const char *target_path,
                                   int mount_actor) {
    if (!propagation_shape_valid(source) || !propagation_shape_valid(parent) ||
        !propagation_shape_valid(target) || target->parent_id != parent->mount_id ||
        !path_is_prefix(parent->mount_point, target_path))
        return 0;
    if (mount_actor && source->has_shared &&
        (!target->has_shared || source->shared_id != target->shared_id))
        return 0;
    if (mount_actor && source->has_master &&
        (!target->has_master || source->master_id != target->master_id))
        return 0;
    if (mount_actor && parent->has_shared && !target->has_shared) return 0;
    return 1;
}

uint32_t mnr_validate_actor_receipt(const struct mnr_actor_receipt *receipt,
                                    const struct mnr_actor_expectation *expected,
                                    const char *source_path,
                                    const char *target_path) {
    uint32_t hold = 0U;
    if (!receipt || !expected || !source_path || !target_path) return UINT32_MAX;
    if (!receipt->pid_before || receipt->pid_before != receipt->pid_after ||
        !receipt->starttime_before ||
        receipt->starttime_before != receipt->starttime_after)
        hold |= MNR_HOLD_PROCESS_IDENTITY;
    if (!receipt->mnt_ns_before ||
        receipt->mnt_ns_before != receipt->mnt_ns_after)
        hold |= MNR_HOLD_MNT_NS_CHANGED;
    int receipt_context_valid = context_present(receipt->context);
    int expected_context_valid = context_present(expected->context);
    int source_valid = mount_struct_valid(&receipt->source_mount);
    int parent_valid = mount_struct_valid(&receipt->target_parent_mount);
    int target_valid = mount_struct_valid(&receipt->target_mount);
    if (!receipt_context_valid) hold |= MNR_HOLD_CONTEXT;
    if (!receipt->ids_present) hold |= MNR_HOLD_IDS;
    if (!expected->present || !expected->pid ||
        receipt->pid_before != expected->pid ||
        !receipt->ids_present || !receipt_context_valid ||
        !expected_context_valid ||
        !ids_equal(&receipt->ids, &expected->ids) ||
        !string_equal(receipt->context, expected->context))
        hold |= MNR_HOLD_EXPECTATION;
    if (!source_valid ||
        !path_is_prefix(receipt->source_mount.mount_point, source_path))
        hold |= MNR_HOLD_SOURCE_MOUNT;
    if (!target_valid ||
        !string_equal(receipt->target_mount.mount_point, target_path))
        hold |= MNR_HOLD_TARGET_MOUNT;
    if (!parent_valid ||
        receipt->target_mount.parent_id !=
            receipt->target_parent_mount.mount_id)
        hold |= MNR_HOLD_TARGET_MOUNT;
    if (!(hold & (MNR_HOLD_SOURCE_MOUNT | MNR_HOLD_TARGET_MOUNT)) &&
        mnr_validate_bind(&receipt->source_mount, source_path,
                          &receipt->target_mount, target_path))
        hold |= MNR_HOLD_BINDING_IDENTITY;
    if ((source_valid &&
         (mnr_option_present(receipt->source_mount.mount_options, "noexec") ||
          mnr_option_present(receipt->source_mount.super_options, "noexec"))) ||
        (target_valid &&
         (mnr_option_present(receipt->target_mount.mount_options, "noexec") ||
          mnr_option_present(receipt->target_mount.super_options, "noexec"))))
        hold |= MNR_HOLD_NOEXEC;
    if (!identity_equal(&receipt->source_path, &receipt->target_path))
        hold |= MNR_HOLD_PATH_IDENTITY;
    if (receipt->source_mount.unknown_optional_fields ||
        receipt->target_parent_mount.unknown_optional_fields ||
        receipt->target_mount.unknown_optional_fields)
        hold |= MNR_HOLD_UNKNOWN_OPTIONAL;
    if (!source_valid || !target_valid ||
        !route_properties_valid(&receipt->source_mount,
                                &receipt->target_mount))
        hold |= MNR_HOLD_ROUTE_PROPERTIES;
    if (!source_valid || !parent_valid || !target_valid ||
        !propagation_route_valid(&receipt->source_mount,
                                 &receipt->target_parent_mount,
                                 &receipt->target_mount, target_path,
                                 expected->mount_actor != 0U))
        hold |= MNR_HOLD_PROPAGATION;
    return hold;
}

static int same_mount(const struct mnr_mountinfo *a,
                      const struct mnr_mountinfo *b, int require_ids) {
    if (!mount_struct_valid(a) || !mount_struct_valid(b)) return 0;
    if (require_ids &&
        (a->mount_id != b->mount_id || a->parent_id != b->parent_id))
        return 0;
    if (!(a->major == b->major && a->minor == b->minor &&
           string_equal(a->root, b->root) &&
           string_equal(a->mount_point, b->mount_point) &&
           string_equal(a->fs_type, b->fs_type) &&
           string_equal(a->mount_source, b->mount_source)))
        return 0;
    if (!require_ids) return 1;
    return string_equal(a->mount_options, b->mount_options) &&
           string_equal(a->super_options, b->super_options) &&
           a->has_shared == b->has_shared &&
           (!a->has_shared || a->shared_id == b->shared_id) &&
           a->has_master == b->has_master &&
           (!a->has_master || a->master_id == b->master_id) &&
           a->has_propagate_from == b->has_propagate_from &&
           (!a->has_propagate_from ||
            a->propagate_from_id == b->propagate_from_id) &&
           a->unbindable == b->unbindable;
}

uint32_t mnr_validate_cross_view(const struct mnr_actor_receipt *owner,
                                 uint32_t owner_hold,
                                 const struct mnr_actor_receipt *actor,
                                 uint32_t actor_hold) {
    if (!owner || !actor || owner_hold || actor_hold ||
        !owner->mnt_ns_after || !actor->mnt_ns_after)
        return MNR_HOLD_CROSS_VIEW;
    int same_namespace = owner->mnt_ns_after == actor->mnt_ns_after;
    if (!same_mount(&owner->target_mount, &actor->target_mount,
                    same_namespace) ||
        !identity_equal(&owner->target_path, &actor->target_path) ||
        !identity_equal(&owner->source_path, &actor->source_path))
        return MNR_HOLD_CROSS_VIEW;
    return 0U;
}
