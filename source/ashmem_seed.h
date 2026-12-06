#ifndef TAS305_ASHMEM_SEED_H
#define TAS305_ASHMEM_SEED_H

#include <stdint.h>

int open_target_ashmem(char path_out[256]);

/* Place a task_security_struct-shaped record at area+0x10.  The stale waiter
 * is deliberately stored at +0x10 so exact rb_erase Path B selects its
 * +0x10 collateral branch, leaving exec_sid/create_sid at zero. */
int install_fake_security(int fd, uint64_t area, uint32_t sid,
                          uint64_t stale_waiter, uint64_t *fake_security_out);

#endif
