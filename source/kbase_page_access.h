#ifndef TAS305_KBASE_PAGE_ACCESS_H
#define TAS305_KBASE_PAGE_ACCESS_H

#include "kbase_mmap_bridge.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct kbase_page_access {
    int fd;
    int active;
    int restored;
    int detached;
    int poisoned;
    int recovery_dontfork;
    unsigned live_pins;
    uint64_t area;
    uint64_t file;
    uint64_t text_base;
    uint64_t fake_fops;
    uint64_t original_fops;
    size_t file_delta;
    void *recovery_mapping;
    struct kbase_mmap_plan recovery_plan;
};

struct kbase_page_pin {
    uint64_t page;
    void *mapping;
    int live;
};

#define KBASE_PIN_SPAN_MAX_PAGES 2U

/* A bounded direct-map range retained across f_op restoration.  The task,
 * cred and task_security_struct ranges used by the final tail are all shorter
 * than one page, but their runtime object offsets are not page-alignment
 * guarantees, so each range may cover two adjacent pages. */
struct kbase_pin_span {
    uint64_t start;
    size_t length;
    unsigned count;
    int live;
    struct kbase_page_pin pins[KBASE_PIN_SPAN_MAX_PAGES];
};

/* Run before the stale write while fd still uses the original ashmem table.
 * It installs the complete overlay for the file recovery page. */
int kbase_page_access_preseed(int fd, uint64_t area, uint64_t file,
                              uint64_t text_base,
                              struct kbase_mmap_plan *recovery_plan);

/* Run only after file->f_op has been changed to recovery_plan->fops_ptr. */
int kbase_page_access_open(struct kbase_page_access *access, int fd,
                           uint64_t area, uint64_t file, uint64_t text_base,
                           const struct kbase_mmap_plan *recovery_plan);

/* Supported direct-map or bootstrap kimage ranges.  Reads and writes split
 * by page; writes verify each page before unmapping.  Callers that require an
 * atomic multi-page update must provide their own compare/rollback protocol. */
ssize_t kbase_page_access_read(struct kbase_page_access *access,
                               uint64_t address, void *value, size_t length);
ssize_t kbase_page_access_write(struct kbase_page_access *access,
                                uint64_t address, const void *value,
                                size_t length);

/* One-shot worker path.  These helpers deliberately do not accept a
 * kbase_page_access object: the long-lived broker recovery VMA is marked
 * MADV_DONTFORK and must remain owned by the broker parent.  Only direct
 * linear-map ranges are accepted; callers must normalize any kimage address
 * to its validated linear alias before forking the worker. */
ssize_t kbase_page_access_ephemeral_read(int fd, uint64_t area,
                                         uint64_t text_base,
                                         uint64_t address, void *value,
                                         size_t length);
ssize_t kbase_page_access_ephemeral_write(int fd, uint64_t area,
                                          uint64_t text_base,
                                          uint64_t address,
                                          const void *value,
                                          size_t length);

/* Persistent pins are created while fake fops is active, then remain usable
 * after f_op restoration.  They are the only supported post-restore data
 * path and must be individually unmapped before finish(). */
int kbase_page_access_pin(struct kbase_page_access *access, uint64_t page,
                          struct kbase_page_pin *pin);
ssize_t kbase_page_pin_read(const struct kbase_page_pin *pin,
                            uint64_t address, void *value, size_t length);
ssize_t kbase_page_pin_write(const struct kbase_page_pin *pin,
                             uint64_t address, const void *value,
                             size_t length);
int kbase_page_access_unpin(struct kbase_page_access *access,
                            struct kbase_page_pin *pin);

/* Pins every page intersecting [start, start + length).  The range must fit
 * in at most two pages.  A failed construction rolls back every page pinned
 * by that call; if a rollback munmap itself fails the still-live pages remain
 * represented in span so the caller cannot mistake the object for clean. */
int kbase_page_access_pin_span(struct kbase_page_access *access,
                               uint64_t start, size_t length,
                               struct kbase_pin_span *span);
ssize_t kbase_pin_span_read(const struct kbase_pin_span *span,
                            uint64_t address, void *value, size_t length);
ssize_t kbase_pin_span_write(const struct kbase_pin_span *span,
                             uint64_t address, const void *value,
                             size_t length);
/* Unmaps in reverse page order. */
int kbase_page_access_unpin_span(struct kbase_page_access *access,
                                 struct kbase_pin_span *span);

/* Pure validation used before W1 so arithmetic/address-class failures never
 * first appear after file->f_op has been modified. */
int kbase_page_access_span_supported(uint64_t start, size_t length);

/* Restores only file->f_op: private_data was never changed.  Existing pins
 * remain live, but no further ioctl/mmap is permitted. */
int kbase_page_access_restore(struct kbase_page_access *access);
/* Transfer the recovery VMA exclusively to the current broker process.  A
 * successful return is required before it may fork untrusted request
 * workers. */
int kbase_page_access_dontfork_recovery(struct kbase_page_access *access);
/* Parent-side broker handoff: detach only the caller's recovery VMA while the
 * broker retains the shared file and fake fops. */
int kbase_page_access_detach_unrestored(struct kbase_page_access *access);
/* Recoverable abort: broker restored the shared fop; verify that fact through
 * this process's still-live recovery mapping before finish(). */
int kbase_page_access_adopt_restored(struct kbase_page_access *access);
/* Requires all external pins gone; removes the recovery VMA.  Only then may
 * the caller close the original ashmem fd. */
int kbase_page_access_finish(struct kbase_page_access *access);

#endif
