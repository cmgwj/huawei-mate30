#ifndef AVC_CURRENT_BOOT_SU_SYMLINK_TXN_H
#define AVC_CURRENT_BOOT_SU_SYMLINK_TXN_H

#include <stddef.h>
#include <stdint.h>

/* Published revision: protocol/fixture only.  All four authorities default off. */
#ifndef AVC_CURRENT_BOOT_SU_TXN_PROFILE
#define AVC_CURRENT_BOOT_SU_TXN_PROFILE 0
#endif
#ifndef AVC_CURRENT_BOOT_SU_TXN_POSIX
#define AVC_CURRENT_BOOT_SU_TXN_POSIX 0
#endif
#ifndef AVC_CURRENT_BOOT_SU_TXN_OUTER_AVC
#define AVC_CURRENT_BOOT_SU_TXN_OUTER_AVC 0
#endif
#ifndef AVC_CURRENT_BOOT_SU_TXN_ARTIFACTS
#define AVC_CURRENT_BOOT_SU_TXN_ARTIFACTS 0
#endif

#define AVC_CURRENT_BOOT_SU_TXN_MAGIC UINT32_C(0x53555458)
#define AVC_CURRENT_BOOT_SU_TXN_VERSION UINT32_C(1)
#define AVC_CURRENT_BOOT_SU_TXN_PATH_DIGEST_DOMAIN UINT64_C(0x53555f5631)

enum avc_current_boot_su_txn_state {
    AVC_CURRENT_BOOT_SU_TXN_NEW = 0,
    AVC_CURRENT_BOOT_SU_TXN_BOUND = 1,
    AVC_CURRENT_BOOT_SU_TXN_INTENT_ARMED = 2,
    AVC_CURRENT_BOOT_SU_TXN_APPLIED = 3,
    AVC_CURRENT_BOOT_SU_TXN_RESTORED = 4,
    AVC_CURRENT_BOOT_SU_TXN_FINAL = 5,
    AVC_CURRENT_BOOT_SU_TXN_PARKED = 6,
};

enum avc_current_boot_su_txn_result {
    AVC_CURRENT_BOOT_SU_TXN_FAILED = 0,
    AVC_CURRENT_BOOT_SU_TXN_CHANGED = 1,
    AVC_CURRENT_BOOT_SU_TXN_AMBIGUOUS = 2,
};

enum avc_current_boot_su_outer_avc_state {
    AVC_CURRENT_BOOT_SU_OUTER_AVC_APPLIED = 1,
    AVC_CURRENT_BOOT_SU_OUTER_AVC_RESTORED = 2,
};

enum avc_current_boot_su_park_reason {
    AVC_CURRENT_BOOT_SU_PARK_OWNER = 1,
    AVC_CURRENT_BOOT_SU_PARK_OUTER_AVC = 2,
    AVC_CURRENT_BOOT_SU_PARK_INTENT = 3,
    AVC_CURRENT_BOOT_SU_PARK_CREATE = 4,
    AVC_CURRENT_BOOT_SU_PARK_READBACK = 5,
    AVC_CURRENT_BOOT_SU_PARK_LEDGER = 6,
    AVC_CURRENT_BOOT_SU_PARK_REMOVE = 7,
    AVC_CURRENT_BOOT_SU_PARK_RECOVERY = 8,
    AVC_CURRENT_BOOT_SU_PARK_FINAL = 9,
};

struct avc_current_boot_su_identity {
    uint64_t dev;
    uint64_t ino;
    uint64_t metadata_generation;
    uint64_t uid;
    uint64_t gid;
    uint64_t mode;
};

struct avc_current_boot_su_owner_receipt {
    uint32_t exact;
    uint32_t held;
    uint64_t session_digest;
    uint64_t boot_digest;
    uint64_t lease_digest;
    uint64_t owner_generation;
};

struct avc_current_boot_su_outer_avc_receipt {
    uint32_t exact;
    uint32_t state;
    uint64_t contract_digest;
    uint64_t transaction_digest;
    uint64_t generation_before;
    uint64_t generation_after;
};

struct avc_current_boot_su_readback {
    uint32_t exact;
    uint32_t absent;
    uint64_t parent_dev;
    uint64_t parent_ino;
    struct avc_current_boot_su_identity link;
    uint64_t link_text_digest;
    uint64_t label_digest;
    uint64_t target_dev;
    uint64_t target_ino;
};

struct avc_current_boot_su_txn_config {
    uint32_t magic;
    uint32_t version;
    uint32_t live_profile;
    uint32_t do_not_run;
    uint64_t session_digest;
    uint64_t boot_digest;
    uint64_t artifact_manifest_digest;
    uint64_t owner_lease_digest;
    uint64_t owner_generation;
    uint64_t outer_avc_contract_digest;
    uint64_t outer_avc_transaction_digest;
    uint64_t parent_dev;
    uint64_t parent_ino;
    uint64_t magisk_dev;
    uint64_t magisk_ino;
    uint64_t magisk_sha256_digest;
    uint64_t expected_link_text_digest;
    uint64_t expected_label_digest;
    uint64_t expected_uid;
    uint64_t expected_gid;
};

/*
 * The backend is the future POSIX/authority bridge.  In this revision there is
 * intentionally no implementation that can touch a filesystem.  In
 * particular, create_symlink_noreplace means symlinkat("./magisk", pinned,
 * "su"): symlinkat is the symlink-specific atomic O_EXCL/no-replace primitive.
 */
struct avc_current_boot_su_txn_backend {
    uint64_t (*mutation_generation)(void *opaque);
    int (*capture_owner)(void *opaque, uint32_t expected_held,
                         struct avc_current_boot_su_owner_receipt *receipt);
    int (*capture_outer_avc)(
        void *opaque, uint32_t expected_state,
        struct avc_current_boot_su_outer_avc_receipt *receipt);
    int (*arm_intent)(void *opaque, const struct avc_current_boot_su_txn_config *config,
                      uint64_t *intent_digest_out);
    int (*create_symlink_noreplace)(void *opaque, uint64_t intent_digest);
    int (*capture_readback)(void *opaque,
                            struct avc_current_boot_su_readback *receipt);
    int (*record_created_identity)(
        void *opaque, uint64_t intent_digest,
        const struct avc_current_boot_su_identity *identity);
    int (*remove_exact_identity)(
        void *opaque, uint64_t intent_digest,
        const struct avc_current_boot_su_identity *identity);
    int (*disarm_intent)(void *opaque, uint64_t intent_digest);
    void (*park)(void *opaque, uint32_t reason);
};

struct avc_current_boot_su_txn {
    uint32_t magic;
    uint32_t state;
    uint32_t callback_count;
    uint32_t changed;
    uint32_t parked_reason;
    uint64_t intent_digest;
    uint64_t observed_generation;
    struct avc_current_boot_su_identity created_identity;
    struct avc_current_boot_su_txn_config config;
    const struct avc_current_boot_su_txn_backend *backend;
    void *backend_opaque;
};

void avc_current_boot_su_txn_init(struct avc_current_boot_su_txn *txn);
int avc_current_boot_su_txn_bind(
    struct avc_current_boot_su_txn *txn,
    const struct avc_current_boot_su_txn_config *config,
    const struct avc_current_boot_su_txn_backend *backend,
    void *backend_opaque);
int avc_current_boot_su_txn_apply(struct avc_current_boot_su_txn *txn);
int avc_current_boot_su_txn_cleanup(struct avc_current_boot_su_txn *txn);
int avc_current_boot_su_txn_recover(struct avc_current_boot_su_txn *txn);
int avc_current_boot_su_txn_finalize(struct avc_current_boot_su_txn *txn);

#endif
