#ifndef TAS305_FINAL_CHAIN_H
#define TAS305_FINAL_CHAIN_H

/* Full reviewed chain entry.  The offline artifact links this symbol but its
 * fail-closed main never calls it. */
int tas305_final_chain_entry(void);

/* Current-boot evidence collector.  This stops before kbase pre-seeding,
 * broker creation, rt_mutex carrier setup, rb_erase, kernel-memory access,
 * credential changes, or any persistent filesystem mutation. */
int tas305_final_chain_readonly_preflight(void);

#endif
