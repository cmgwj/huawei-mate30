#ifndef TAS305_TASKSEC_CAPTURE_H
#define TAS305_TASKSEC_CAPTURE_H

#include <stdint.h>

/* Read-only perf witness for the exact selinux_getprocattr window. */
int capture_current_tasksec(uint64_t *tasksec_out);

/* Read-only perf witness for one selinux_getprocattr invocation stream.  It
 * independently resolves the self task from x0 before its first overwrite,
 * and the task_security_struct from x22 after it is formed. */
int capture_current_task_identity(uint64_t *task_out,
                                  uint64_t *tasksec_out);

#endif
