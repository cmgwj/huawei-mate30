#define _GNU_SOURCE
#include "root_tail.h"

#include "target.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(CAP_LAST_CAP == CAP_CHECKPOINT_RESTORE,
               "unexpected capability header");
_Static_assert(TAS305_CAP_LAST >= CAP_LAST_CAP && TAS305_CAP_LAST < 63U,
               "unexpected exact-target capability range");

#define TAS305_SHELL_CONTEXT_LOCAL "u:r:shell:s0"
#define ROOT_TAIL_CRED_PIN_LENGTH CRED_SIZE

struct cred_ids {
    uint32_t uid, gid, suid, sgid, euid, egid, fsuid, fsgid;
};

struct tasksec_record {
    uint32_t osid, sid, exec_sid, create_sid, keycreate_sid, sockcreate_sid;
};

struct cap_state {
    uint32_t securebits;
    uint64_t inheritable, permitted, effective, bounding, ambient;
};

static int pin_read(const struct kbase_pin_span *span, uint64_t address,
                    void *value, size_t length) {
    return kbase_pin_span_read(span, address, value, length) ==
                   (ssize_t)length
               ? 0 : -1;
}

static int pin_write(const struct kbase_pin_span *span, uint64_t address,
                     const void *value, size_t length) {
    return kbase_pin_span_write(span, address, value, length) ==
                   (ssize_t)length
               ? 0 : -1;
}

static int ids_are_shell(const struct cred_ids *ids) {
    return ids->uid == 2000 && ids->gid == 2000 && ids->suid == 2000 &&
           ids->sgid == 2000 && ids->euid == 2000 && ids->egid == 2000 &&
           ids->fsuid == 2000 && ids->fsgid == 2000;
}

static int ids_are_root(const struct cred_ids *ids) {
    return ids->uid == 0 && ids->gid == 0 && ids->suid == 0 &&
           ids->sgid == 0 && ids->euid == 0 && ids->egid == 0 &&
           ids->fsuid == 0 && ids->fsgid == 0;
}

static int direct_aligned_object(uint64_t address, size_t length,
                                 uint64_t alignment) {
    return address && alignment && !(address & (alignment - 1U)) &&
           kbase_page_access_span_supported(address, length);
}

static int no_supplementary_root_group(void) {
    gid_t groups[256];
    int count = getgroups((int)(sizeof(groups) / sizeof(groups[0])), groups);
    if (count < 0) return 0;
    for (int i = 0; i < count; i++)
        if (groups[i] == 0) return 0;
    return 1;
}

static int read_caps(const struct kbase_pin_span *span, uint64_t cred,
                     struct cap_state *caps) {
    memset(caps, 0, sizeof(*caps));
    return pin_read(span, cred + CRED_SECUREBITS_OFF, &caps->securebits,
                    sizeof(caps->securebits)) ||
           pin_read(span, cred + CRED_CAP_INHERITABLE_OFF,
                    &caps->inheritable, sizeof(caps->inheritable)) ||
           pin_read(span, cred + CRED_CAP_PERMITTED_OFF,
                    &caps->permitted, sizeof(caps->permitted)) ||
           pin_read(span, cred + CRED_CAP_EFFECTIVE_OFF,
                    &caps->effective, sizeof(caps->effective)) ||
           pin_read(span, cred + CRED_CAP_BSET_OFF,
                    &caps->bounding, sizeof(caps->bounding)) ||
           pin_read(span, cred + CRED_CAP_AMBIENT_OFF,
                    &caps->ambient, sizeof(caps->ambient))
               ? -1 : 0;
}

static int read_task_creds(const struct kbase_pin_span *task_span,
                           uint64_t task, uint64_t *real_cred,
                           uint64_t *cred) {
    uint32_t pid = 0;
    if (!task_span || !real_cred || !cred ||
        pin_read(task_span, task + TASK_PID_OFF, &pid, sizeof(pid)) ||
        pid != (uint32_t)syscall(SYS_gettid) ||
        pin_read(task_span, task + TASK_REAL_CRED_OFF, real_cred,
                 sizeof(*real_cred)) ||
        pin_read(task_span, task + TASK_CRED_OFF, cred, sizeof(*cred)) ||
        *real_cred != *cred ||
        !direct_aligned_object(*cred, ROOT_TAIL_CRED_PIN_LENGTH, 8U))
        return -1;
    return 0;
}

static int current_context_is(const char *expected) {
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char value[96] = {0};
    ssize_t got = read(fd, value, sizeof(value) - 1U);
    int close_result = close(fd);
    if (got <= 0 || close_result != 0) return 0;
    value[got] = 0;
    value[strcspn(value, "\r\n")] = 0;
    return strcmp(value, expected) == 0;
}

int root_tail_recovery_proven(const struct root_tail_transaction *tx) {
    if (!tx || tx->prepared || tx->sid_attempted || tx->sid_switched ||
        tx->setid_started || tx->gid_committed || tx->old_cred_restored ||
        tx->uid_committed || tx->broker_shell_proven || tx->finalized)
        return 0;
    return tx->recovery_proof == ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
           tx->recovery_proof == ROOT_TAIL_RECOVERY_ROLLBACK;
}

/* Every recoverable return is routed through a fresh explicit shell-context
 * proof.  A completed rollback is stronger than the entry proof and must not
 * be downgraded when the caller-facing RECOVERED result is produced. */
static int recovered_with_shell_proof(struct root_tail_transaction *tx) {
    if (!tx || tx->prepared || tx->sid_attempted || tx->sid_switched ||
        tx->setid_started || !current_context_is(TAS305_SHELL_CONTEXT_LOCAL))
        return ROOT_TAIL_FATAL_PARTIAL;
    if (tx->recovery_proof == ROOT_TAIL_RECOVERY_NONE)
        tx->recovery_proof = ROOT_TAIL_RECOVERY_SHELL_ENTRY;
    else if (tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY &&
             tx->recovery_proof != ROOT_TAIL_RECOVERY_ROLLBACK)
        return ROOT_TAIL_FATAL_PARTIAL;
    return ROOT_TAIL_RECOVERED;
}

static int userspace_securebits_is(uint32_t expected) {
    errno = 0;
    long value = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
    return value >= 0 && (uint32_t)value == expected;
}

int root_tail_discover_cap_mask(uint64_t *mask, unsigned *last_cap) {
    if (!mask || !last_cap) return -1;
    for (unsigned cap = 0; cap < 64U; cap++) {
        errno = 0;
        long result = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (result < 0) {
            if (errno != EINVAL || cap == 0 || cap > 63U) return -1;
            *last_cap = cap - 1U;
            *mask = cap == 64U ? UINT64_MAX : (1ULL << cap) - 1ULL;
            return *last_cap == TAS305_CAP_LAST ? 0 : -1;
        }
        if (result > 1) return -1;
    }
    return -1;
}

static int transaction_matches(const struct root_tail_transaction *tx,
                               uint64_t expected_bset,
                               uint64_t expected_effective,
                               uint32_t expected_sid,
                               uint32_t expected_securebits) {
    uint64_t bset = 0, effective = 0;
    uint32_t sid = 0, securebits = 0;
    return pin_read(tx->cred_span, tx->cred + CRED_CAP_BSET_OFF,
                    &bset, sizeof(bset)) == 0 &&
           pin_read(tx->cred_span, tx->cred + CRED_CAP_EFFECTIVE_OFF,
                    &effective, sizeof(effective)) == 0 &&
           pin_read(tx->cred_span, tx->cred + CRED_SECUREBITS_OFF,
                    &securebits, sizeof(securebits)) == 0 &&
           pin_read(tx->tasksec_span, tx->tasksec + SELINUX_SID_OFF,
                    &sid, sizeof(sid)) == 0 &&
           bset == expected_bset && effective == expected_effective &&
           sid == expected_sid && securebits == expected_securebits;
}

int root_tail_rollback(struct root_tail_transaction *tx) {
    if (!tx || !tx->prepared || tx->sid_attempted || tx->sid_switched ||
        tx->setid_started ||
        tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
        !tx->cred_span ||
        !tx->cred_span->live || !tx->tasksec_span ||
        !tx->tasksec_span->live)
        return -1;
    if (pin_write(tx->cred_span, tx->cred + CRED_CAP_EFFECTIVE_OFF,
                  &tx->saved_effective, sizeof(tx->saved_effective)) ||
        pin_write(tx->tasksec_span, tx->tasksec + SELINUX_SID_OFF,
                  &tx->saved_sid, sizeof(tx->saved_sid)) ||
        pin_write(tx->cred_span, tx->cred + CRED_CAP_BSET_OFF,
                  &tx->saved_bset, sizeof(tx->saved_bset)) ||
        pin_write(tx->cred_span, tx->cred + CRED_SECUREBITS_OFF,
                  &tx->saved_securebits, sizeof(tx->saved_securebits)) ||
        !transaction_matches(tx, tx->saved_bset, tx->saved_effective,
                             tx->saved_sid, tx->saved_securebits) ||
        !userspace_securebits_is(tx->saved_securebits) ||
        !current_context_is(TAS305_SHELL_CONTEXT_LOCAL))
        return -1;
    tx->prepared = 0;
    tx->recovery_proof = ROOT_TAIL_RECOVERY_ROLLBACK;
    return 0;
}

int root_tail_prepare(struct root_tail_transaction *tx,
                      const struct kbase_pin_span *task_span,
                      const struct kbase_pin_span *cred_span,
                      const struct kbase_pin_span *tasksec_span,
                      uint64_t task, uint64_t captured_cred,
                      uint64_t tasksec, uint32_t shell_sid,
                      uint32_t target_sid, uint64_t cap_mask) {
    if (!tx) return ROOT_TAIL_FATAL_PARTIAL;
    memset(tx, 0, sizeof(*tx));
    if (!current_context_is(TAS305_SHELL_CONTEXT_LOCAL))
        return ROOT_TAIL_FATAL_PARTIAL;
    tx->recovery_proof = ROOT_TAIL_RECOVERY_SHELL_ENTRY;
    if (!task_span || !cred_span || !tasksec_span ||
        !tas305_kernel_ptr(task) || !tas305_kernel_ptr(captured_cred) ||
        !tas305_kernel_ptr(tasksec) || !shell_sid || !target_sid ||
        (task & 7U) || (captured_cred & 7U) || (tasksec & 3U) ||
        shell_sid == target_sid || cap_mask == UINT64_MAX ||
        (cap_mask & (cap_mask + 1U)) != 0 ||
        !(cap_mask & (1ULL << CAP_SETUID)) ||
        !(cap_mask & (1ULL << CAP_SETGID)))
        return recovered_with_shell_proof(tx);
    tx->task_span = task_span;
    tx->cred_span = cred_span;
    tx->tasksec_span = tasksec_span;
    tx->task = task;
    tx->cred = captured_cred;
    tx->tasksec = tasksec;
    tx->shell_sid = shell_sid;
    tx->target_sid = target_sid;
    tx->cap_mask = cap_mask;

    uint32_t pid = 0;
    uint64_t real_cred = 0, cred = 0, security = 0;
    struct cred_ids ids = {0};
    struct cap_state caps = {0};
    struct tasksec_record tsec = {0};
    errno = 0;
    long no_new_privs = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    long seccomp = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    int pid_read = pin_read(task_span, task + TASK_PID_OFF, &pid,
                            sizeof(pid));
    int real_cred_read = pin_read(task_span, task + TASK_REAL_CRED_OFF,
                                  &real_cred, sizeof(real_cred));
    int cred_read = pin_read(task_span, task + TASK_CRED_OFF, &cred,
                             sizeof(cred));
    pid_t current_tid = (pid_t)syscall(SYS_gettid);
    int task_gate_ok = no_new_privs == 0 && seccomp == 0 && !pid_read &&
                       !real_cred_read && !cred_read &&
                       pid == (uint32_t)current_tid &&
                       real_cred == captured_cred && cred == captured_cred;
    printf("ROOT_PREPARE_TASK_GATE nnp=%ld seccomp=%ld pid_read=%d "
           "real_read=%d cred_read=%d pid=%u tid=%d "
           "real_cred=0x%016llx cred=0x%016llx captured=0x%016llx ok=%d\n",
           no_new_privs, seccomp, pid_read, real_cred_read, cred_read, pid,
           current_tid, (unsigned long long)real_cred,
           (unsigned long long)cred, (unsigned long long)captured_cred,
           task_gate_ok);
    if (!task_gate_ok) {
        puts("ROOT_PREPARE identity_gate_failed stage=task");
        return recovered_with_shell_proof(tx);
    }

    int ids_read = pin_read(cred_span, cred + CRED_UID_OFF, &ids,
                            sizeof(ids));
    int groups_ok = no_supplementary_root_group();
    int caps_read = read_caps(cred_span, cred, &caps);
    errno = 0;
    long userspace_securebits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
    int security_read = pin_read(cred_span, cred + CRED_SECURITY_OFF,
                                 &security, sizeof(security));
    uint64_t tasksec_delta = tasksec >= security ? tasksec - security :
                                                   UINT64_MAX;
    int cred_gate_ok = !ids_read && ids_are_shell(&ids) && groups_ok &&
                       !caps_read &&
                       caps.securebits == TAS305_SHELL_SECUREBITS &&
                       userspace_securebits == TAS305_SHELL_SECUREBITS &&
                       !caps.inheritable && !caps.permitted &&
                       !caps.effective &&
                       caps.bounding == TAS305_SHELL_CAP_BSET &&
                       !caps.ambient &&
                       !security_read &&
                       direct_aligned_object(security, sizeof(uint64_t), 8U) &&
                       security != captured_cred && tasksec_delta <= 0x100U &&
                       !(tasksec_delta & 3U);
    printf("ROOT_PREPARE_CRED_GATE ids_read=%d ids=%u/%u/%u/%u/%u/%u/%u/%u "
           "groups_ok=%d caps_read=%d securebits=0x%x user_securebits=0x%lx "
           "inh=0x%016llx prm=0x%016llx eff=0x%016llx "
           "bnd=0x%016llx amb=0x%016llx security_read=%d "
           "security=0x%016llx tasksec=0x%016llx delta=0x%016llx ok=%d\n",
           ids_read, ids.uid, ids.gid, ids.suid, ids.sgid, ids.euid,
           ids.egid, ids.fsuid, ids.fsgid, groups_ok, caps_read,
           caps.securebits, userspace_securebits,
           (unsigned long long)caps.inheritable,
           (unsigned long long)caps.permitted,
           (unsigned long long)caps.effective,
           (unsigned long long)caps.bounding,
           (unsigned long long)caps.ambient, security_read,
           (unsigned long long)security, (unsigned long long)tasksec,
           (unsigned long long)tasksec_delta, cred_gate_ok);
    if (!cred_gate_ok) {
        puts("ROOT_PREPARE identity_gate_failed stage=cred");
        return recovered_with_shell_proof(tx);
    }

    int tsec_read = pin_read(tasksec_span, tasksec, &tsec, sizeof(tsec));
    int tsec_gate_ok = !tsec_read && tsec.osid == shell_sid &&
                       tsec.sid == shell_sid && !tsec.exec_sid &&
                       !tsec.create_sid && !tsec.keycreate_sid &&
                       !tsec.sockcreate_sid;
    printf("ROOT_PREPARE_TSEC_GATE read=%d osid=%u sid=%u exec=%u create=%u "
           "keycreate=%u sockcreate=%u expected=%u ok=%d\n",
           tsec_read, tsec.osid, tsec.sid, tsec.exec_sid, tsec.create_sid,
           tsec.keycreate_sid, tsec.sockcreate_sid, shell_sid, tsec_gate_ok);
    if (!tsec_gate_ok) {
        puts("ROOT_PREPARE identity_gate_failed stage=tsec");
        return recovered_with_shell_proof(tx);
    }

    tx->security = security;
    tx->tasksec_delta = tasksec - security;
    tx->saved_bset = caps.bounding;
    tx->saved_effective = caps.effective;
    tx->saved_sid = tsec.sid;
    tx->saved_securebits = caps.securebits;
    tx->prepared = 1;
    const uint64_t gate_caps = (1ULL << CAP_SETGID) |
                               (1ULL << CAP_SETUID);
    const uint32_t zero_securebits = 0;
    if (pin_write(cred_span, cred + CRED_CAP_BSET_OFF,
                  &cap_mask, sizeof(cap_mask))) {
        if (root_tail_rollback(tx)) return ROOT_TAIL_FATAL_PARTIAL;
        return recovered_with_shell_proof(tx);
    }
    /* A failed target-SID write is not safely distinguishable from a partial
     * transition.  From this attempt onward fail closed; never roll back or
     * perform /proc, stdio, socket, or control-fd operations in the parent. */
    tx->sid_attempted = 1;
    if (pin_write(tasksec_span, tasksec + SELINUX_SID_OFF,
                  &target_sid, sizeof(target_sid)))
        return ROOT_TAIL_FATAL_PARTIAL;
    tx->sid_switched = 1;
    if (
        pin_write(cred_span, cred + CRED_SECUREBITS_OFF,
                  &zero_securebits, sizeof(zero_securebits)) ||
        pin_write(cred_span, cred + CRED_CAP_EFFECTIVE_OFF,
                  &gate_caps, sizeof(gate_caps)) ||
        !transaction_matches(tx, cap_mask, gate_caps, target_sid, 0) ||
        read_caps(cred_span, cred, &caps) || caps.inheritable ||
        caps.permitted || caps.effective != gate_caps ||
        caps.bounding != cap_mask || caps.ambient || caps.securebits ||
        !userspace_securebits_is(0) ||
        pin_read(tasksec_span, tasksec, &tsec, sizeof(tsec)) ||
        tsec.osid != shell_sid || tsec.sid != target_sid || tsec.exec_sid ||
        tsec.create_sid || tsec.keycreate_sid || tsec.sockcreate_sid)
        return ROOT_TAIL_FATAL_PARTIAL;
    /* Do not use stdout while current is in the installd domain.  The ADB
     * socket was created by shell; a denied write would poison stdio until
     * the final shell transition or an explicit rollback clears it. */
    return ROOT_TAIL_OK;
}

static int bounding_mask_is(uint64_t expected) {
    for (unsigned cap = 0; cap < 64U; cap++) {
        errno = 0;
        long value = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        int wanted = (int)((expected >> cap) & 1U);
        if (value < 0) {
            if (errno == EINVAL && !wanted) continue;
            return 0;
        }
        if (value != wanted) return 0;
    }
    return 1;
}

static int userspace_caps_are(uint64_t inheritable, uint64_t permitted,
                              uint64_t effective) {
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0
    };
    struct __user_cap_data_struct data[2] = {{0}};
    if (syscall(SYS_capget, &header, data) != 0) return 0;
    uint64_t got_inheritable = (uint64_t)data[0].inheritable |
                               ((uint64_t)data[1].inheritable << 32U);
    uint64_t got_permitted = (uint64_t)data[0].permitted |
                             ((uint64_t)data[1].permitted << 32U);
    uint64_t got_effective = (uint64_t)data[0].effective |
                             ((uint64_t)data[1].effective << 32U);
    return got_inheritable == inheritable && got_permitted == permitted &&
           got_effective == effective;
}

static int old_open_cred_matches_baseline(
    const struct root_tail_transaction *tx) {
    struct cred_ids ids = {0};
    struct cap_state caps = {0};
    struct tasksec_record tsec = {0};
    uint64_t security = 0;
    return pin_read(tx->cred_span, tx->cred + CRED_UID_OFF, &ids,
                    sizeof(ids)) == 0 &&
           ids_are_shell(&ids) &&
           read_caps(tx->cred_span, tx->cred, &caps) == 0 &&
           caps.securebits == tx->saved_securebits &&
           !caps.inheritable && !caps.permitted &&
           caps.effective == tx->saved_effective &&
           caps.bounding == tx->saved_bset && !caps.ambient &&
           pin_read(tx->cred_span, tx->cred + CRED_SECURITY_OFF,
                    &security, sizeof(security)) == 0 &&
           security == tx->security &&
           pin_read(tx->tasksec_span, tx->tasksec, &tsec,
                    sizeof(tsec)) == 0 &&
           tsec.osid == tx->shell_sid && tsec.sid == tx->saved_sid &&
           !tsec.exec_sid && !tsec.create_sid && !tsec.keycreate_sid &&
           !tsec.sockcreate_sid &&
           transaction_matches(tx, tx->saved_bset, tx->saved_effective,
                               tx->saved_sid, tx->saved_securebits);
}

static int old_open_cred_matches_prepared(
    const struct root_tail_transaction *tx) {
    struct cred_ids ids = {0};
    struct cap_state caps = {0};
    struct tasksec_record tsec = {0};
    uint64_t security = 0;
    const uint64_t gate_caps = (1ULL << CAP_SETGID) |
                               (1ULL << CAP_SETUID);
    return pin_read(tx->cred_span, tx->cred + CRED_UID_OFF, &ids,
                    sizeof(ids)) == 0 &&
           ids_are_shell(&ids) &&
           read_caps(tx->cred_span, tx->cred, &caps) == 0 &&
           !caps.securebits && !caps.inheritable && !caps.permitted &&
           caps.effective == gate_caps && caps.bounding == tx->cap_mask &&
           !caps.ambient &&
           pin_read(tx->cred_span, tx->cred + CRED_SECURITY_OFF,
                    &security, sizeof(security)) == 0 &&
           security == tx->security &&
           pin_read(tx->tasksec_span, tx->tasksec, &tsec,
                    sizeof(tsec)) == 0 &&
           tsec.osid == tx->shell_sid && tsec.sid == tx->target_sid &&
           !tsec.exec_sid && !tsec.create_sid && !tsec.keycreate_sid &&
           !tsec.sockcreate_sid &&
           transaction_matches(tx, tx->cap_mask, gate_caps,
                               tx->target_sid, 0);
}

static int restore_old_open_cred(struct root_tail_transaction *tx) {
    if (!old_open_cred_matches_prepared(tx) ||
        pin_write(tx->cred_span, tx->cred + CRED_CAP_EFFECTIVE_OFF,
                  &tx->saved_effective, sizeof(tx->saved_effective)) ||
        pin_write(tx->tasksec_span, tx->tasksec + SELINUX_SID_OFF,
                  &tx->saved_sid, sizeof(tx->saved_sid)) ||
        pin_write(tx->cred_span, tx->cred + CRED_CAP_BSET_OFF,
                  &tx->saved_bset, sizeof(tx->saved_bset)) ||
        pin_write(tx->cred_span, tx->cred + CRED_SECUREBITS_OFF,
                  &tx->saved_securebits, sizeof(tx->saved_securebits)) ||
        !old_open_cred_matches_baseline(tx))
        return -1;
    return 0;
}

static int userspace_ids_are_gid_stage(void) {
    uid_t uid[3] = {(uid_t)-1, (uid_t)-1, (uid_t)-1};
    gid_t gid[3] = {(gid_t)-1, (gid_t)-1, (gid_t)-1};
    return syscall(SYS_getresuid, &uid[0], &uid[1], &uid[2]) == 0 &&
           syscall(SYS_getresgid, &gid[0], &gid[1], &gid[2]) == 0 &&
           uid[0] == 2000 && uid[1] == 2000 && uid[2] == 2000 &&
           gid[0] == 0 && gid[1] == 0 && gid[2] == 0;
}

int root_tail_commit_gid_and_restore_open_cred(
    struct root_tail_transaction *tx) {
    uint64_t before_real = 0, before_cred = 0;
    if (!tx || !tx->prepared || !tx->sid_attempted || !tx->sid_switched ||
        tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
        tx->setid_started || tx->finalized ||
        !tx->task_span || !tx->task_span->live || !tx->cred_span ||
        !tx->cred_span->live || !tx->tasksec_span ||
        !tx->tasksec_span->live || !tx->target_sid || !tx->cap_mask ||
        read_task_creds(tx->task_span, tx->task, &before_real,
                        &before_cred) ||
        before_real != tx->cred || before_cred != tx->cred ||
        !userspace_securebits_is(0)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    tx->setid_started = 1;
    long gid_result = syscall(SYS_setresgid, 0, 0, 0);
    if (gid_result != 0)
        return ROOT_TAIL_FATAL_PARTIAL;
    uid_t gid_stage_uid[3] = {(uid_t)-1, (uid_t)-1, (uid_t)-1};
    gid_t gid_stage_gid[3] = {(gid_t)-1, (gid_t)-1, (gid_t)-1};
    uint64_t gid_real = 0, gid_cred = 0;
    const uint64_t gate_caps = (1ULL << CAP_SETGID) |
                               (1ULL << CAP_SETUID);
    if (syscall(SYS_getresuid, &gid_stage_uid[0], &gid_stage_uid[1],
                &gid_stage_uid[2]) != 0 ||
        syscall(SYS_getresgid, &gid_stage_gid[0], &gid_stage_gid[1],
                &gid_stage_gid[2]) != 0 ||
        gid_stage_uid[0] != 2000 || gid_stage_uid[1] != 2000 ||
        gid_stage_uid[2] != 2000 || gid_stage_gid[0] || gid_stage_gid[1] ||
        gid_stage_gid[2] ||
        read_task_creds(tx->task_span, tx->task, &gid_real, &gid_cred) ||
        gid_real == tx->cred || gid_cred == tx->cred ||
        !userspace_caps_are(0, 0, gate_caps) ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_securebits_is(0)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    tx->setgid_cred = gid_cred;
    tx->gid_committed = 1;
    if (restore_old_open_cred(tx))
        return ROOT_TAIL_FATAL_PARTIAL;
    uint64_t stable_real = 0, stable_cred = 0;
    if (read_task_creds(tx->task_span, tx->task, &stable_real,
                        &stable_cred) ||
        stable_real != gid_cred || stable_cred != gid_cred ||
        !userspace_ids_are_gid_stage() ||
        !userspace_caps_are(0, 0, gate_caps) ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_securebits_is(0) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0 ||
        !old_open_cred_matches_baseline(tx)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    tx->old_cred_restored = 1;
    return ROOT_TAIL_OK;
}

int root_tail_commit_uid(struct root_tail_transaction *tx) {
    uint64_t before_real = 0, before_cred = 0;
    const uint64_t gate_caps = (1ULL << CAP_SETGID) |
                               (1ULL << CAP_SETUID);
    if (!tx || !tx->prepared || !tx->sid_attempted || !tx->sid_switched ||
        tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
        !tx->setid_started || !tx->gid_committed ||
        !tx->old_cred_restored || tx->finalized || !tx->task_span ||
        tx->final_cred ||
        !tx->task_span->live || !tx->cred_span || tx->cred_span->live ||
        !tx->tasksec_span || tx->tasksec_span->live ||
        read_task_creds(tx->task_span, tx->task, &before_real,
                        &before_cred) ||
        before_real != tx->setgid_cred || before_cred != tx->setgid_cred ||
        !userspace_ids_are_gid_stage() ||
        !userspace_caps_are(0, 0, gate_caps) ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_securebits_is(0)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    long uid_result = syscall(SYS_setresuid, 0, 0, 0);
    if (uid_result != 0)
        return ROOT_TAIL_FATAL_PARTIAL;
    uid_t uid[3] = {(uid_t)-1, (uid_t)-1, (uid_t)-1};
    gid_t gid[3] = {(gid_t)-1, (gid_t)-1, (gid_t)-1};
    uint64_t final_real = 0, final_cred = 0;
    if (syscall(SYS_getresuid, &uid[0], &uid[1], &uid[2]) != 0 ||
        syscall(SYS_getresgid, &gid[0], &gid[1], &gid[2]) != 0 ||
        uid[0] || uid[1] || uid[2] || gid[0] || gid[1] || gid[2] ||
        read_task_creds(tx->task_span, tx->task, &final_real,
                        &final_cred) ||
        final_real != final_cred || final_real == tx->cred ||
        final_real == tx->setgid_cred || final_cred == tx->cred ||
        final_cred == tx->setgid_cred ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_caps_are(0, 0, 0) ||
        !userspace_securebits_is(0) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    tx->final_cred = final_cred;
    tx->uid_committed = 1;
    return ROOT_TAIL_OK;
}

static int userspace_ids_are_root(void) {
    uid_t uid[3] = {(uid_t)-1, (uid_t)-1, (uid_t)-1};
    gid_t gid[3] = {(gid_t)-1, (gid_t)-1, (gid_t)-1};
    return syscall(SYS_getresuid, &uid[0], &uid[1], &uid[2]) == 0 &&
           syscall(SYS_getresgid, &gid[0], &gid[1], &gid[2]) == 0 &&
           uid[0] == 0 && uid[1] == 0 && uid[2] == 0 && gid[0] == 0 &&
           gid[1] == 0 && gid[2] == 0;
}

static int broker_result_addresses_match(
    const struct root_tail_transaction *tx, uint64_t expected_cred,
    uint64_t expected_security, uint64_t expected_tasksec) {
    return tx && tx->tasksec_delta <= 0x100U &&
           !(tx->tasksec_delta & 3U) && tx->final_cred &&
           expected_cred == tx->final_cred && expected_cred != tx->cred &&
           expected_cred != tx->setgid_cred &&
           direct_aligned_object(expected_cred, ROOT_TAIL_CRED_PIN_LENGTH,
                                 8U) &&
           direct_aligned_object(expected_security, sizeof(uint64_t), 8U) &&
           expected_security != tx->security &&
           expected_security != tx->cred &&
           expected_security != tx->setgid_cred &&
           expected_security != expected_cred &&
           expected_security <= UINT64_MAX - tx->tasksec_delta &&
           expected_security + tx->tasksec_delta == expected_tasksec &&
           expected_tasksec != tx->tasksec &&
           expected_tasksec != tx->cred &&
           expected_tasksec != tx->setgid_cred &&
           expected_tasksec != expected_cred && !(expected_tasksec & 3U) &&
           kbase_page_access_span_supported(expected_tasksec,
                                            SELINUX_TASKSEC_SIZE);
}

int root_tail_accept_broker_refresh_noio(
    struct root_tail_transaction *tx, uint64_t expected_cred,
    uint64_t expected_security, uint64_t expected_tasksec) {
    uint64_t real_cred = 0, cred = 0;
    if (!tx || !tx->prepared || !tx->sid_attempted || !tx->sid_switched ||
        tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
        !tx->setid_started || !tx->gid_committed ||
        !tx->old_cred_restored || !tx->uid_committed || tx->finalized ||
        tx->broker_shell_proven || tx->broker_cred || tx->broker_security ||
        tx->broker_tasksec || !tx->task_span || !tx->task_span->live ||
        !tx->cred_span || tx->cred_span->live || !tx->tasksec_span ||
        tx->tasksec_span->live ||
        !broker_result_addresses_match(tx, expected_cred,
                                       expected_security,
                                       expected_tasksec) ||
        read_task_creds(tx->task_span, tx->task, &real_cred, &cred) ||
        real_cred != expected_cred || cred != expected_cred ||
        !userspace_ids_are_root() ||
        !userspace_caps_are(0, tx->cap_mask, tx->cap_mask) ||
        !bounding_mask_is(tx->cap_mask) || !userspace_securebits_is(0) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    tx->broker_cred = expected_cred;
    tx->broker_security = expected_security;
    tx->broker_tasksec = expected_tasksec;
    tx->broker_shell_proven = 1;
    return ROOT_TAIL_OK;
}

int root_tail_verify_broker_refresh(struct root_tail_transaction *tx,
                                    struct kbase_page_access *access,
                                    uint64_t expected_cred,
                                    uint64_t expected_security,
                                    uint64_t expected_tasksec,
                                    struct root_tail_post_setid *post) {
    if (!tx || !access || !post || post->cred_span.live ||
        post->tasksec_span.live || !tx->prepared || !tx->sid_attempted ||
        !tx->sid_switched ||
        tx->recovery_proof != ROOT_TAIL_RECOVERY_SHELL_ENTRY ||
        !tx->setid_started ||
        !tx->gid_committed || !tx->old_cred_restored ||
        !tx->uid_committed || !tx->broker_shell_proven || tx->finalized ||
        !tx->task_span || !tx->task_span->live ||
        !tx->cred_span || tx->cred_span->live || !tx->tasksec_span ||
        tx->tasksec_span->live || !access->active || access->restored ||
        access->detached || access->poisoned ||
        tx->broker_cred != expected_cred ||
        tx->broker_security != expected_security ||
        tx->broker_tasksec != expected_tasksec ||
        !broker_result_addresses_match(tx, expected_cred,
                                       expected_security,
                                       expected_tasksec)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    /* The no-I/O proof and its exact addresses dominate the first /proc
     * access.  This marks the beginning of the independent post-quiet
     * verification rather than contributing to the broker proof itself. */
    if (!current_context_is(TAS305_SHELL_CONTEXT_LOCAL))
        return ROOT_TAIL_FATAL_PARTIAL;

    uint64_t real_cred = 0, cred = 0;
    if (read_task_creds(tx->task_span, tx->task, &real_cred, &cred) ||
        real_cred != expected_cred || cred != expected_cred ||
        !userspace_ids_are_root() ||
        !userspace_caps_are(0, tx->cap_mask, tx->cap_mask) ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_securebits_is(0) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    memset(post, 0, sizeof(*post));
    post->cred = expected_cred;
    post->security = expected_security;
    post->tasksec = expected_tasksec;
    if (kbase_page_access_pin_span(access, expected_cred,
                                   ROOT_TAIL_CRED_PIN_LENGTH,
                                   &post->cred_span)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }

    struct cred_ids ids;
    struct cap_state caps;
    uint64_t security = 0;
    if (pin_read(&post->cred_span, expected_cred + CRED_UID_OFF, &ids,
                 sizeof(ids)) ||
        !ids_are_root(&ids) ||
        read_caps(&post->cred_span, expected_cred, &caps) ||
        caps.securebits || caps.inheritable ||
        caps.permitted != tx->cap_mask || caps.effective != tx->cap_mask ||
        caps.bounding != tx->cap_mask || caps.ambient ||
        pin_read(&post->cred_span, expected_cred + CRED_SECURITY_OFF,
                 &security,
                 sizeof(security)) ||
        security != expected_security) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }
    if (kbase_page_access_pin_span(access, expected_tasksec,
                                   SELINUX_TASKSEC_SIZE,
                                   &post->tasksec_span)) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }

    struct tasksec_record tsec;
    uint64_t stable_real = 0, stable_cred = 0;
    if (read_task_creds(tx->task_span, tx->task, &stable_real,
                        &stable_cred) ||
        stable_real != expected_cred || stable_cred != expected_cred ||
        pin_read(&post->cred_span, expected_cred + CRED_UID_OFF, &ids,
                 sizeof(ids)) ||
        !ids_are_root(&ids) ||
        read_caps(&post->cred_span, expected_cred, &caps) ||
        caps.securebits || caps.inheritable ||
        caps.permitted != tx->cap_mask || caps.effective != tx->cap_mask ||
        caps.bounding != tx->cap_mask || caps.ambient ||
        pin_read(&post->cred_span, expected_cred + CRED_SECURITY_OFF,
                 &security, sizeof(security)) ||
        security != expected_security ||
        pin_read(&post->tasksec_span, expected_tasksec, &tsec,
                 sizeof(tsec)) ||
        tsec.osid != tx->shell_sid || tsec.sid != tx->shell_sid ||
        tsec.exec_sid || tsec.create_sid || tsec.keycreate_sid ||
        tsec.sockcreate_sid ||
        !userspace_ids_are_root() ||
        !userspace_caps_are(0, tx->cap_mask, tx->cap_mask) ||
        !bounding_mask_is(tx->cap_mask) ||
        !userspace_securebits_is(0) ||
        !current_context_is(TAS305_SHELL_CONTEXT_LOCAL) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return ROOT_TAIL_FATAL_PARTIAL;
    }

    tx->finalized = 1;
    post->verified = 1;
    clearerr(stdout);
    printf("ROOT_BROKER_REFRESH verified task=0x%016llx old_cred=0x%016llx "
           "new_cred=0x%016llx old_tasksec=0x%016llx "
           "new_tasksec=0x%016llx sid=%u caps=0x%016llx\n",
           (unsigned long long)tx->task, (unsigned long long)tx->cred,
           (unsigned long long)post->cred,
           (unsigned long long)tx->tasksec,
           (unsigned long long)post->tasksec, tx->shell_sid,
           (unsigned long long)tx->cap_mask);
    return ROOT_TAIL_OK;
}

int root_tail_prepare_shell_exec(struct root_tail_shell_exec *prepared,
                                 const char *socket_name,
                                 const char *cookie_hex) {
    if (!prepared || !socket_name || !socket_name[0] || !cookie_hex ||
        strlen(cookie_hex) != 32U) {
        errno = EINVAL;
        return -1;
    }
    memset(prepared, 0, sizeof(*prepared));
    int socket_length =
        snprintf(prepared->socket_env, sizeof(prepared->socket_env),
                 "GHOSTLOCK_KRW_SOCKET=%s", socket_name);
    int cookie_length =
        snprintf(prepared->cookie_env, sizeof(prepared->cookie_env),
                 "GHOSTLOCK_KRW_COOKIE=%s", cookie_hex);
    if (socket_length < 0 ||
        socket_length >= (int)sizeof(prepared->socket_env) ||
        cookie_length < 0 ||
        cookie_length >= (int)sizeof(prepared->cookie_env)) {
        memset(prepared, 0, sizeof(*prepared));
        errno = EINVAL;
        return -1;
    }
    return 0;
}

_Noreturn void root_tail_exec_shell(
    const struct root_tail_shell_exec *prepared) {
    if (!prepared || !prepared->socket_env[0] || !prepared->cookie_env[0])
        _exit(127);
    char *const argv[] = {(char *)"/system/bin/sh", (char *)"-i", NULL};
    char *const envp[] = {
        (char *)"PATH=/system/bin:/system/xbin:/vendor/bin:/product/bin",
        (char *)"HOME=/data/local/tmp", (char *)"TERM=xterm-256color",
        (char *)prepared->socket_env, (char *)prepared->cookie_env, NULL
    };
    execve(argv[0], argv, envp);
    _exit(127);
}
