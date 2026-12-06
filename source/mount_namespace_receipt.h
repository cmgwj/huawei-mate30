#ifndef TAS305_MOUNT_NAMESPACE_RECEIPT_H
#define TAS305_MOUNT_NAMESPACE_RECEIPT_H

#include <stddef.h>
#include <stdint.h>

#define MNR_PATH_MAX 512U
#define MNR_OPTIONS_MAX 384U
#define MNR_FS_MAX 64U
#define MNR_SOURCE_MAX 256U
#define MNR_CONTEXT_MAX 192U

struct mnr_ids {
    uint32_t uid[4];
    uint32_t gid[4];
};

struct mnr_mountinfo {
    uint64_t mount_id;
    uint64_t parent_id;
    uint32_t major;
    uint32_t minor;
    uint64_t shared_id;
    uint64_t master_id;
    uint64_t propagate_from_id;
    uint8_t has_shared;
    uint8_t has_master;
    uint8_t has_propagate_from;
    uint8_t unbindable;
    uint8_t unknown_optional_fields;
    char root[MNR_PATH_MAX];
    char mount_point[MNR_PATH_MAX];
    char mount_options[MNR_OPTIONS_MAX];
    char fs_type[MNR_FS_MAX];
    char mount_source[MNR_SOURCE_MAX];
    char super_options[MNR_OPTIONS_MAX];
};

struct mnr_path_identity {
    uint64_t device;
    uint64_t inode;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint8_t present;
};

struct mnr_actor_receipt {
    uint32_t pid_before;
    uint32_t pid_after;
    uint64_t starttime_before;
    uint64_t starttime_after;
    uint64_t mnt_ns_before;
    uint64_t mnt_ns_after;
    uint8_t ids_present;
    struct mnr_ids ids;
    char context[MNR_CONTEXT_MAX];
    struct mnr_mountinfo source_mount;
    struct mnr_mountinfo target_parent_mount;
    struct mnr_mountinfo target_mount;
    struct mnr_path_identity source_path;
    struct mnr_path_identity target_path;
};

struct mnr_actor_expectation {
    uint8_t present;
    uint8_t mount_actor;
    uint32_t pid;
    struct mnr_ids ids;
    char context[MNR_CONTEXT_MAX];
};

enum mnr_hold_reason {
    MNR_HOLD_PROCESS_IDENTITY = 1U << 0,
    MNR_HOLD_MNT_NS_CHANGED = 1U << 1,
    MNR_HOLD_CONTEXT = 1U << 2,
    MNR_HOLD_IDS = 1U << 3,
    MNR_HOLD_SOURCE_MOUNT = 1U << 4,
    MNR_HOLD_TARGET_MOUNT = 1U << 5,
    MNR_HOLD_BINDING_IDENTITY = 1U << 6,
    MNR_HOLD_NOEXEC = 1U << 7,
    MNR_HOLD_PATH_IDENTITY = 1U << 8,
    MNR_HOLD_UNKNOWN_OPTIONAL = 1U << 9,
    MNR_HOLD_CROSS_VIEW = 1U << 10,
    MNR_HOLD_ROUTE_PROPERTIES = 1U << 11,
    MNR_HOLD_PROPAGATION = 1U << 12,
    MNR_HOLD_EXPECTATION = 1U << 13,
};

/* All parsers consume caller-provided text only. They never open /proc. */
int mnr_parse_ns_inode(const char *text, size_t length, uint64_t *inode_out);
int mnr_parse_proc_stat_starttime(const char *text, size_t length,
                                  uint32_t expected_pid,
                                  uint64_t *starttime_out);
int mnr_parse_status_ids(const char *text, size_t length,
                         struct mnr_ids *ids_out);
int mnr_parse_context(const char *text, size_t length, char *context_out,
                      size_t capacity);
int mnr_parse_mountinfo_line(const char *line, size_t length,
                             struct mnr_mountinfo *mount_out);

/* Return 1 for one match, 0 for none, -1 for malformed input, -2 for ambiguity. */
int mnr_find_unique_mount(const char *text, size_t length,
                          const char *mount_point,
                          struct mnr_mountinfo *mount_out);
int mnr_find_covering_mount(const char *text, size_t length,
                            const char *path,
                            struct mnr_mountinfo *mount_out);
int mnr_find_mount_by_id(const char *text, size_t length, uint64_t mount_id,
                         struct mnr_mountinfo *mount_out);

int mnr_option_present(const char *options, const char *option);
int mnr_validate_bind(const struct mnr_mountinfo *source_mount,
                      const char *source_path,
                      const struct mnr_mountinfo *target_mount,
                      const char *target_path);
/* Validator structs must be zero-initialized and filled by these parsers. */
uint32_t mnr_validate_actor_receipt(const struct mnr_actor_receipt *receipt,
                                    const struct mnr_actor_expectation *expected,
                                    const char *source_path,
                                    const char *target_path);
uint32_t mnr_validate_cross_view(const struct mnr_actor_receipt *owner,
                                 uint32_t owner_hold,
                                 const struct mnr_actor_receipt *actor,
                                 uint32_t actor_hold);

#endif
