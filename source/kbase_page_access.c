#define _GNU_SOURCE
#include "kbase_page_access.h"

#include "target.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

#define KBASE_LINEAR_START TAS305_LINEAR_START
#define KBASE_LINEAR_BYTES (TAS305_LINEAR_END - TAS305_LINEAR_START)

static int direct_object(uint64_t address, size_t length) {
    if (!length || address < KBASE_LINEAR_START ||
        address > UINT64_MAX - (length - 1U))
        return 0;
    uint64_t last = address + length - 1U;
    return address - KBASE_LINEAR_START < KBASE_LINEAR_BYTES &&
           last - KBASE_LINEAR_START < KBASE_LINEAR_BYTES;
}

static uint64_t load64(const unsigned char *mapping, size_t offset) {
    uint64_t value = 0;
    memcpy(&value, mapping + offset, sizeof(value));
    return value;
}

static int access_ready(const struct kbase_page_access *access) {
    return access && access->fd >= 0 && access->active &&
           !access->restored && !access->detached && !access->poisoned &&
           access->recovery_mapping &&
           access->recovery_mapping != MAP_FAILED;
}

int kbase_page_access_preseed(int fd, uint64_t area, uint64_t file,
                              uint64_t text_base,
                              struct kbase_mmap_plan *recovery_plan) {
    if (fd < 0 || !recovery_plan || !direct_object(area, 0xf0U) ||
        !direct_object(file, FILE_PRIVATE_DATA_OFF + sizeof(uint64_t))) {
        errno = EINVAL;
        return -1;
    }
    uint64_t page = file & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    size_t delta = (size_t)(file - page);
    if (delta > KBASE_MMAP_PAGE_SIZE -
                    (FILE_PRIVATE_DATA_OFF + sizeof(uint64_t))) {
        errno = ERANGE;
        return -1;
    }
    if (kbase_mmap_bridge_build(area, text_base, page, recovery_plan) ||
        recovery_plan->fops_ptr != area + 0x40U ||
        kbase_mmap_bridge_apply_name(fd, recovery_plan)) {
        if (!errno) errno = EINVAL;
        return -1;
    }
    return 0;
}

int kbase_page_access_open(struct kbase_page_access *access, int fd,
                           uint64_t area, uint64_t file, uint64_t text_base,
                           const struct kbase_mmap_plan *recovery_plan) {
    if (!access || fd < 0 || !recovery_plan ||
        kbase_mmap_bridge_validate(recovery_plan) ||
        recovery_plan->area != area ||
        recovery_plan->text_base != text_base ||
        recovery_plan->target_page !=
            (file & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U))) {
        errno = EINVAL;
        return -1;
    }
    memset(access, 0, sizeof(*access));
    access->fd = fd;
    access->area = area;
    access->file = file;
    access->text_base = text_base;
    access->fake_fops = recovery_plan->fops_ptr;
    access->original_fops = text_base + OFF_ASHMEM_FOPS;
    access->file_delta = (size_t)(file - recovery_plan->target_page);
    access->recovery_plan = *recovery_plan;
    if (access->file_delta > KBASE_MMAP_PAGE_SIZE -
                                 (FILE_PRIVATE_DATA_OFF + sizeof(uint64_t))) {
        errno = ERANGE;
        return -1;
    }
    access->recovery_mapping =
        kbase_mmap_bridge_map_page(fd, &access->recovery_plan);
    if (access->recovery_mapping == MAP_FAILED) return -1;
    const unsigned char *bytes = access->recovery_mapping;
    uint64_t observed_fops =
        load64(bytes, access->file_delta + FILE_FOP_OFF);
    uint64_t observed_private =
        load64(bytes, access->file_delta + FILE_PRIVATE_DATA_OFF);
    if (observed_fops != access->fake_fops || observed_private != area) {
        (void)kbase_mmap_bridge_unmap_page(access->recovery_mapping);
        access->recovery_mapping = MAP_FAILED;
        access->poisoned = 1;
        errno = EFAULT;
        return -1;
    }
    access->active = 1;
    return 0;
}

static void *map_target(struct kbase_page_access *access, uint64_t page,
                        int write_access) {
    struct kbase_mmap_plan plan;
    if (!access_ready(access) ||
        kbase_mmap_bridge_build(access->area, access->text_base, page,
                                &plan) ||
        plan.fops_ptr != access->fake_fops ||
        kbase_mmap_bridge_apply_name(access->fd, &plan)) {
        if (!errno) errno = EINVAL;
        return MAP_FAILED;
    }
    return kbase_mmap_bridge_map_page_prot(
        access->fd, &plan, write_access ? PROT_READ | PROT_WRITE : PROT_READ);
}

ssize_t kbase_page_access_read(struct kbase_page_access *access,
                               uint64_t address, void *value, size_t length) {
    if (!value || !access_ready(access) ||
        !kbase_mmap_bridge_address_supported(access->text_base, address,
                                             length, 0)) {
        errno = EINVAL;
        return -1;
    }
    unsigned char *output = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        void *mapping = map_target(access, page, 0);
        if (mapping == MAP_FAILED) return -1;
        memcpy(output + done, (const unsigned char *)mapping + delta, chunk);
        if (kbase_mmap_bridge_unmap_page(mapping)) {
            access->poisoned = 1;
            return -1;
        }
        done += chunk;
    }
    return (ssize_t)done;
}

ssize_t kbase_page_access_write(struct kbase_page_access *access,
                                uint64_t address, const void *value,
                                size_t length) {
    if (!value || !access_ready(access) ||
        !kbase_mmap_bridge_address_supported(access->text_base, address,
                                             length, 1)) {
        errno = EINVAL;
        return -1;
    }
    const unsigned char *input = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        void *mapping = map_target(access, page, 1);
        if (mapping == MAP_FAILED) return -1;
        unsigned char *target = (unsigned char *)mapping + delta;
        memcpy(target, input + done, chunk);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        int matches = memcmp(target, input + done, chunk) == 0;
        if (kbase_mmap_bridge_unmap_page(mapping)) {
            access->poisoned = 1;
            return -1;
        }
        if (!matches) {
            errno = EIO;
            return -1;
        }
        done += chunk;
    }
    return (ssize_t)done;
}

static int ephemeral_build_plan(uint64_t area, uint64_t text_base,
                                uint64_t page,
                                struct kbase_mmap_plan *plan) {
    if (!plan || !direct_object(page, KBASE_MMAP_PAGE_SIZE) ||
        (page & (KBASE_MMAP_PAGE_SIZE - 1U)) ||
        kbase_mmap_bridge_classify_page(text_base, page) !=
            KBASE_MMAP_ADDRESS_LINEAR ||
        kbase_mmap_bridge_build(area, text_base, page, plan) ||
        plan->fops_ptr != area + 0x40U) {
        if (!errno) errno = EINVAL;
        return -1;
    }
    return 0;
}

static void *ephemeral_map_target(int fd, uint64_t area, uint64_t text_base,
                                  uint64_t page, int write_access) {
    struct kbase_mmap_plan plan;
    if (fd < 0 || ephemeral_build_plan(area, text_base, page, &plan) ||
        kbase_mmap_bridge_apply_name(fd, &plan))
        return MAP_FAILED;
    return kbase_mmap_bridge_map_page_prot(
        fd, &plan, write_access ? PROT_READ | PROT_WRITE : PROT_READ);
}

ssize_t kbase_page_access_ephemeral_read(int fd, uint64_t area,
                                         uint64_t text_base,
                                         uint64_t address, void *value,
                                         size_t length) {
    if (!value || !direct_object(address, length) ||
        kbase_mmap_bridge_address_supported(text_base, address, length, 0) !=
            KBASE_MMAP_ADDRESS_LINEAR) {
        errno = EINVAL;
        return -1;
    }
    unsigned char *output = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        void *mapping = ephemeral_map_target(fd, area, text_base, page, 0);
        if (mapping == MAP_FAILED) return -1;
        memcpy(output + done, (const unsigned char *)mapping + delta, chunk);
        if (kbase_mmap_bridge_unmap_page(mapping)) return -1;
        done += chunk;
    }
    return (ssize_t)done;
}

ssize_t kbase_page_access_ephemeral_write(int fd, uint64_t area,
                                          uint64_t text_base,
                                          uint64_t address,
                                          const void *value,
                                          size_t length) {
    if (!value || !direct_object(address, length) ||
        kbase_mmap_bridge_address_supported(text_base, address, length, 1) !=
            KBASE_MMAP_ADDRESS_LINEAR) {
        errno = EINVAL;
        return -1;
    }
    /* Prove every page is arithmetically encodable before the first write.
     * A later mmap can still fail, so the broker's transaction layer must
     * continue to treat a multi-page operation as potentially partial. */
    uint64_t first_page =
        address & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    uint64_t last_page = (address + length - 1U) &
                         ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    for (uint64_t page = first_page;; page += KBASE_MMAP_PAGE_SIZE) {
        struct kbase_mmap_plan plan;
        if (ephemeral_build_plan(area, text_base, page, &plan)) return -1;
        if (page == last_page) break;
        if (page > UINT64_MAX - KBASE_MMAP_PAGE_SIZE) {
            errno = ERANGE;
            return -1;
        }
    }
    const unsigned char *input = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        void *mapping = ephemeral_map_target(fd, area, text_base, page, 1);
        if (mapping == MAP_FAILED) return -1;
        unsigned char *target = (unsigned char *)mapping + delta;
        memcpy(target, input + done, chunk);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        int matches = memcmp(target, input + done, chunk) == 0;
        if (kbase_mmap_bridge_unmap_page(mapping)) return -1;
        if (!matches) {
            errno = EIO;
            return -1;
        }
        done += chunk;
    }
    return (ssize_t)done;
}

int kbase_page_access_pin(struct kbase_page_access *access, uint64_t page,
                          struct kbase_page_pin *pin) {
    if (!pin || pin->live ||
        !direct_object(page, KBASE_MMAP_PAGE_SIZE) ||
        (page & (KBASE_MMAP_PAGE_SIZE - 1U)) || !access_ready(access)) {
        errno = EINVAL;
        return -1;
    }
    void *mapping = map_target(access, page, 1);
    if (mapping == MAP_FAILED) return -1;
    pin->page = page;
    pin->mapping = mapping;
    pin->live = 1;
    access->live_pins++;
    return 0;
}

static int pin_range(const struct kbase_page_pin *pin, uint64_t address,
                     size_t length, size_t *delta) {
    if (!pin || !pin->live || !pin->mapping || pin->mapping == MAP_FAILED ||
        !length || address < pin->page ||
        address > UINT64_MAX - (length - 1U))
        return -1;
    *delta = (size_t)(address - pin->page);
    if (*delta >= KBASE_MMAP_PAGE_SIZE ||
        length > KBASE_MMAP_PAGE_SIZE - *delta)
        return -1;
    return 0;
}

ssize_t kbase_page_pin_read(const struct kbase_page_pin *pin,
                            uint64_t address, void *value, size_t length) {
    size_t delta = 0;
    if (!value || pin_range(pin, address, length, &delta)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(value, (const unsigned char *)pin->mapping + delta, length);
    return (ssize_t)length;
}

ssize_t kbase_page_pin_write(const struct kbase_page_pin *pin,
                             uint64_t address, const void *value,
                             size_t length) {
    size_t delta = 0;
    if (!value || pin_range(pin, address, length, &delta)) {
        errno = EINVAL;
        return -1;
    }
    unsigned char *target = (unsigned char *)pin->mapping + delta;
    memcpy(target, value, length);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (memcmp(target, value, length) != 0) {
        errno = EIO;
        return -1;
    }
    return (ssize_t)length;
}

int kbase_page_access_unpin(struct kbase_page_access *access,
                            struct kbase_page_pin *pin) {
    if (!access || !pin || !pin->live || !access->live_pins) {
        errno = EINVAL;
        return -1;
    }
    if (kbase_mmap_bridge_unmap_page(pin->mapping)) {
        access->poisoned = 1;
        return -1;
    }
    memset(pin, 0, sizeof(*pin));
    access->live_pins--;
    return 0;
}

static int span_range(const struct kbase_pin_span *span, uint64_t address,
                      size_t length) {
    if (!span || !span->live || !span->count || !span->length ||
        span->count > KBASE_PIN_SPAN_MAX_PAGES || !length ||
        address < span->start ||
        span->start > UINT64_MAX - (span->length - 1U) ||
        address > UINT64_MAX - (length - 1U))
        return -1;
    uint64_t span_last = span->start + span->length - 1U;
    uint64_t last = address + length - 1U;
    return last <= span_last ? 0 : -1;
}

static const struct kbase_page_pin *span_page(
    const struct kbase_pin_span *span, uint64_t page) {
    for (unsigned i = 0; i < span->count; i++)
        if (span->pins[i].live && span->pins[i].page == page)
            return &span->pins[i];
    return NULL;
}

int kbase_page_access_unpin_span(struct kbase_page_access *access,
                                 struct kbase_pin_span *span) {
    if (!access || !span || !span->live || !span->count ||
        span->count > KBASE_PIN_SPAN_MAX_PAGES) {
        errno = EINVAL;
        return -1;
    }
    int failed = 0;
    for (unsigned i = span->count; i > 0; i--) {
        struct kbase_page_pin *pin = &span->pins[i - 1U];
        if (pin->live && kbase_page_access_unpin(access, pin)) failed = 1;
    }
    for (unsigned i = 0; i < span->count; i++) {
        if (span->pins[i].live) {
            errno = EIO;
            return -1;
        }
    }
    memset(span, 0, sizeof(*span));
    return failed ? -1 : 0;
}

int kbase_page_access_pin_span(struct kbase_page_access *access,
                               uint64_t start, size_t length,
                               struct kbase_pin_span *span) {
    if (!span || span->live || span->count ||
        !direct_object(start, length) ||
        start > UINT64_MAX - (length - 1U)) {
        errno = EINVAL;
        return -1;
    }
    uint64_t first = start & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    uint64_t last_address = start + length - 1U;
    uint64_t last = last_address & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    uint64_t page_delta = last - first;
    unsigned count = (unsigned)(page_delta / KBASE_MMAP_PAGE_SIZE) + 1U;
    if (last < first || page_delta % KBASE_MMAP_PAGE_SIZE ||
        count > KBASE_PIN_SPAN_MAX_PAGES) {
        errno = ERANGE;
        return -1;
    }
    span->start = start;
    span->length = length;
    span->count = count;
    span->live = 1;
    for (unsigned i = 0; i < count; i++) {
        uint64_t page = first + (uint64_t)i * KBASE_MMAP_PAGE_SIZE;
        if (kbase_page_access_pin(access, page, &span->pins[i])) {
            int saved = errno;
            if (i != 0 && kbase_page_access_unpin_span(access, span))
                return -1;
            if (i == 0) memset(span, 0, sizeof(*span));
            errno = saved;
            return -1;
        }
    }
    return 0;
}

int kbase_page_access_span_supported(uint64_t start, size_t length) {
    if (!direct_object(start, length) ||
        start > UINT64_MAX - (length - 1U))
        return 0;
    uint64_t first = start & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    uint64_t last = (start + length - 1U) &
                    ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
    if (last < first) return 0;
    uint64_t pages = (last - first) / KBASE_MMAP_PAGE_SIZE + 1U;
    return pages <= KBASE_PIN_SPAN_MAX_PAGES;
}

ssize_t kbase_pin_span_read(const struct kbase_pin_span *span,
                            uint64_t address, void *value, size_t length) {
    if (!value || span_range(span, address, length)) {
        errno = EINVAL;
        return -1;
    }
    unsigned char *output = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        const struct kbase_page_pin *pin = span_page(span, page);
        if (!pin || kbase_page_pin_read(pin, current, output + done, chunk) !=
                        (ssize_t)chunk) {
            if (!errno) errno = EFAULT;
            return -1;
        }
        done += chunk;
    }
    return (ssize_t)done;
}

ssize_t kbase_pin_span_write(const struct kbase_pin_span *span,
                             uint64_t address, const void *value,
                             size_t length) {
    if (!value || span_range(span, address, length)) {
        errno = EINVAL;
        return -1;
    }
    const unsigned char *input = value;
    size_t done = 0;
    while (done < length) {
        uint64_t current = address + done;
        uint64_t page = current & ~(uint64_t)(KBASE_MMAP_PAGE_SIZE - 1U);
        size_t delta = (size_t)(current - page);
        size_t chunk = KBASE_MMAP_PAGE_SIZE - delta;
        if (chunk > length - done) chunk = length - done;
        const struct kbase_page_pin *pin = span_page(span, page);
        if (!pin || kbase_page_pin_write(pin, current, input + done, chunk) !=
                        (ssize_t)chunk) {
            if (!errno) errno = EFAULT;
            return -1;
        }
        done += chunk;
    }
    return (ssize_t)done;
}

int kbase_page_access_restore(struct kbase_page_access *access) {
    if (!access_ready(access)) {
        errno = EINVAL;
        return -1;
    }
    unsigned char *bytes = access->recovery_mapping;
    uint64_t private_data =
        load64(bytes, access->file_delta + FILE_PRIVATE_DATA_OFF);
    uint64_t current_fops =
        load64(bytes, access->file_delta + FILE_FOP_OFF);
    if (private_data != access->area || current_fops != access->fake_fops) {
        access->poisoned = 1;
        errno = EFAULT;
        return -1;
    }
    uint64_t *slot = (uint64_t *)(void *)(bytes + access->file_delta +
                                          FILE_FOP_OFF);
    __atomic_store_n(slot, access->original_fops, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != access->original_fops ||
        load64(bytes, access->file_delta + FILE_PRIVATE_DATA_OFF) !=
            access->area) {
        access->poisoned = 1;
        errno = EIO;
        return -1;
    }
    access->restored = 1;
    access->active = 0;
    return 0;
}

int kbase_page_access_dontfork_recovery(struct kbase_page_access *access) {
    if (!access_ready(access) || access->live_pins) {
        errno = EINVAL;
        return -1;
    }
    if (access->recovery_dontfork) return 0;
    if (madvise(access->recovery_mapping, KBASE_MMAP_PAGE_SIZE,
                MADV_DONTFORK))
        return -1;
    access->recovery_dontfork = 1;
    return 0;
}

int kbase_page_access_detach_unrestored(struct kbase_page_access *access) {
    if (!access_ready(access) || access->live_pins) {
        errno = EINVAL;
        return -1;
    }
    const unsigned char *bytes = access->recovery_mapping;
    if (load64(bytes, access->file_delta + FILE_FOP_OFF) !=
            access->fake_fops ||
        load64(bytes, access->file_delta + FILE_PRIVATE_DATA_OFF) !=
            access->area) {
        access->poisoned = 1;
        errno = EFAULT;
        return -1;
    }
    if (kbase_mmap_bridge_unmap_page(access->recovery_mapping)) {
        access->poisoned = 1;
        return -1;
    }
    access->recovery_mapping = MAP_FAILED;
    access->active = 0;
    access->detached = 1;
    return 0;
}

int kbase_page_access_adopt_restored(struct kbase_page_access *access) {
    if (!access_ready(access) || access->live_pins) {
        errno = EINVAL;
        return -1;
    }
    const unsigned char *bytes = access->recovery_mapping;
    if (load64(bytes, access->file_delta + FILE_FOP_OFF) !=
            access->original_fops ||
        load64(bytes, access->file_delta + FILE_PRIVATE_DATA_OFF) !=
            access->area) {
        access->poisoned = 1;
        errno = EFAULT;
        return -1;
    }
    access->active = 0;
    access->restored = 1;
    return 0;
}

int kbase_page_access_finish(struct kbase_page_access *access) {
    if (!access || !access->restored || access->active ||
        access->live_pins || !access->recovery_mapping ||
        access->recovery_mapping == MAP_FAILED) {
        errno = EINVAL;
        return -1;
    }
    if (kbase_mmap_bridge_unmap_page(access->recovery_mapping)) {
        access->poisoned = 1;
        return -1;
    }
    access->recovery_mapping = MAP_FAILED;
    return 0;
}
