#ifndef TAS305_KBASE_MMAP_BRIDGE_H
#define TAS305_KBASE_MMAP_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#define KBASE_MMAP_PAGE_SIZE 4096U
#define KBASE_MMAP_NAME_BYTES 256U
#define KBASE_MMAP_MAX_NAME_PHASES 33U

struct kbase_mmap_name_phase {
    unsigned char input[KBASE_MMAP_NAME_BYTES];
    size_t terminator;
};

struct kbase_mmap_name_program {
    unsigned char target[KBASE_MMAP_NAME_BYTES];
    size_t target_length;
    struct kbase_mmap_name_phase phase[KBASE_MMAP_MAX_NAME_PHASES];
    unsigned phase_count;
};

struct kbase_mmap_plan {
    uint64_t area;
    uint64_t data_ptr;       /* Existing file->private_data: the real area. */
    uint64_t name_ptr;       /* D = area + 0x0b; ASHMEM_SET_NAME destination. */
    uint64_t fops_ptr;       /* F = area + 0x40; external f_op value. */
    uint64_t mmap_slot;      /* F + 0x60. */
    uint64_t text_base;
    uint64_t ioctl_cfi;
    uint64_t compat_ioctl_cfi;
    uint64_t mmap_cfi;
    uint64_t target_page;
    uint64_t encoded_base;
    uint32_t pgoff;
    struct kbase_mmap_name_program names;
};

enum kbase_mmap_address_class {
    KBASE_MMAP_ADDRESS_INVALID = 0,
    KBASE_MMAP_ADDRESS_LINEAR = 1,
    KBASE_MMAP_ADDRESS_KIMAGE = 2
};

/* Exact .305 address classifier.  Kimage writes are restricted to
 * [_sdata, _end); executable/rodata aliases remain read-only. */
int kbase_mmap_bridge_address_supported(uint64_t text_base,
                                         uint64_t address, size_t length,
                                         int write_access);
int kbase_mmap_bridge_classify_page(uint64_t text_base,
                                    uint64_t page);

/* Builds, models and validates the exact name overlay.  private_data must
 * remain the real area; only the external f_op installation uses F.  Any
 * stale-write collateral and teardown remain outside this module. */
int kbase_mmap_bridge_build(uint64_t area, uint64_t text_base,
                            uint64_t target_page,
                            struct kbase_mmap_plan *out);
int kbase_mmap_bridge_validate(const struct kbase_mmap_plan *plan);

/* fd must reach the exact ashmem ioctl callback, either through the original
 * table or through this plan's exact fake ioctl/compat_ioctl entries.  Every
 * phase is checked by the eight-byte strscpy model before any ioctl. */
int kbase_mmap_bridge_apply_name(int fd,
                                 const struct kbase_mmap_plan *plan);

/* Maps exactly one 4 KiB page.  No length, PFN or physical-address scanning
 * interface is exposed.  fd must already have the externally installed
 * private_data=area and f_op=F geometry described by the validated plan. */
void *kbase_mmap_bridge_map_page(int fd,
                                 const struct kbase_mmap_plan *plan);
void *kbase_mmap_bridge_map_page_prot(int fd,
                                      const struct kbase_mmap_plan *plan,
                                      int prot);
int kbase_mmap_bridge_unmap_page(void *mapping);

/* Pure userspace model only: no file, device, ioctl or mmap operations. */
int kbase_mmap_bridge_model_selftest(void);

#endif
