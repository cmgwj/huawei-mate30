# CVE-2026-43499 适配收据 — TAS-AL00 104.2.0.120(SP1C00)

状态：**进行中**（已通过全部前置门与 w_reuse 校准；待 broker arm + permissive + Magisk + su 的实机回执）
最后更新：2026-12-06（第 5 轮）

## 1. 目标标识

| 项 | 值 |
|---|---|
| 机型 | TAS-AL00（Mate 30 / Kirin 990） |
| 系统 | `TAS-AL00 4.2.0.120(SP1C00E100R5P4)` / incremental `104.2.0.120SP1C00` |
| fingerprint | `HUAWEI/TAS-AL00/HWTAS:12/HUAWEITAS-AL00/104.2.0.120SP1C00:user/release-keys` |
| 内核 | `5.10.43 #1 SMP PREEMPT Wed May 22 11:16:32 CST 2024`（clang 12.0.7 r416183b1） |
| 内核镜像 | `D:\fw\kernel_104.2.0.120.img`，71,758,192 B，sha256 `CDB94BB1A898F14E41A803EE9D19F3D45C70255D4058A9E167809659BBAC65A0` |
| 固件包 | `D:\fw\TAS-LGRP1-CHN 104.2.0.120(SP1)\full\update_full_base.zip`（5.24 GB，`UPDATE.APP` 6.3 GB） |
| 镜像来源 | `UPDATE.APP` 内 gzip 流 @`0x4b328a` → ARM64 Image（`image_size=0x4300000`）；banner 与手机 `/proc/version` 逐字符一致 |

## 2. 重推的偏移（全部为 `_text` 相对值）

### 2.1 ashmem 与伪造 fops

| 常量 | 新值 | 证据 |
|---|---|---|
| `OFF_ASHMEM_IOCTL` | `0x0110dcf8` | 与旧版逐指令对比（栈帧 `sub sp,#0x180`、`cmp w1,#0x40087702`、`-0x7704` 分支完全一致） |
| `SIZE_ASHMEM_IOCTL` | `0x00000bbc` | `compat_ashmem_ioctl(0x110e8b4) − ioctl(0x110dcf8)` |
| `OFF_ASHMEM_IOCTL_BIND_LO/HI` | `0x0110dd34` / `0x0110dd6c` | 函数内 `+0x3C`（`mov w8,#0x7702`）与 `+0x74`（`ldr x22,[x19,#0x128]`）逐指令同构 |
| `OFF_ASHMEM_FOPS` | `0x02ecebf8` | 7 个 CFI 跳板全部落在 `struct file_operations` 槽位：`+0x08 llseek / +0x20 read_iter / +0x50 ioctl / +0x58 compat / +0x60 mmap / +0x70 open / +0x80 release` |
| `OFF_ASHMEM_MISC` | `0x03b02978` | 指向 fops 的绝对指针在 `0x3b02988`；其基址 `+0x00 minor=0xff`、`+0x08 name→"ashmem"`、`+0x10 → ashmem_fops` 三重校验 |
| `OFF_ASHMEM_MISC_FOPS` | `MISC + 0x10` | 同上 |
| `OFF_ASHMEM_{LLSEEK,READ_ITER,IOCTL,COMPAT_IOCTL,MMAP,OPEN,RELEASE}_CFI` | `0x24117bc / 0x2412758 / 0x242859c / 0x24285a0 / 0x242298c / 0x2428e14 / 0x2428e18` | `b <函数体>` 唯一命中，且与旧版槽序一致 |
| `OFF_ASHMEM_SHOW_FDINFO_CFI` | `0x2428e18`（复用 release） | **新 build 的 ashmem_fops 无 show_fdinfo 槽**（`+0x88/+0x90/+0x98` 全 0） |
| `OFF_CONFIGFS_{READ_FILE,WRITE_BIN}_CFI` | `0x02420bfc` / `0x02420f80` | 多窗口投票 + 跳板搜索（函数体 0x5944d4 / 0x5953d8，位移均为 −0x19e8c） |
| `OFF_NOOP_LLSEEK_CFI` | `0x02411754` | 投票 + 跳板搜索（当前未被链使用） |

### 2.2 SELinux / 证据采集

| 常量 | 新值 | 证据 |
|---|---|---|
| `selinux_state` | `0x03e12ac8` | `selinux_getprocattr` 的 `adrp 0x3e12000 + add #0xac8` |
| `OFF_SEL_WRITE_CONTEXT` | `0x008f0984` | 投票命中（SELinux 簇位移 −0x2c568） |
| `OFF_SEL_WRITE_CONTEXT_SID_LO/HI` | `0x008f0a28` / `0x008f0a40` | 函数内 `+0xA4`/`+0xBC` 逐指令同构 |
| `OFF_SELINUX_GETPROCATTR` | `0x008e8f90` | 同时引用 `current/exec/fscreate/keycreate/sockcreate` 的唯一函数 |
| `OFF_TASKSEC_READY0_LO/HI` | `0x008e8fe4` / `0x008e8fe8` | `b.eq` + `ldr x8,[x8,#cred]`（相对 +0x54/+0x58） |
| `OFF_TASKSEC_READY1_LO/HI` | `0x008e9024` / `0x008e90a4` | 首个 `strcmp` 字面量 + `add x22,x22,#4`（相对 +0x94/+0x114） |
| 关键函数 | `getresuid 0xf14cc`、`getresgid 0xf1a3c`、`capget 0xdb4e0`、`el0_svc_common 0x9d908`、`sys_call_table 0x2e13e78` | 由 `el0_svc_common` 反汇编读出 CFI 跳板区间 `0x24140b4+0x1db*4`，再按该区间反查 syscall 表 |
| scratch 页 | `0x03c7f000` | 新镜像 `0x3c7e808` 起连续 6.8 MB 全零，取页对齐处且验证 64 KB 全零 |
| `state.policy` 字段 | 运行时自适应 {`0x58`,`0x50`,`0x60`,`0x48`,`0x68`,`0x70`} | `sid_probe` 用 `nprim∈[200,8192]` + sidtab 指针双重校验后选定，避免硬编码 |

### 2.3 结构体布局

| 常量 | 旧 → 新 | 证据 |
|---|---|---|
| `FILE_PRIVATE_DATA_OFF` | `0xd8` → **`0xd0`** | `ashmem_ioctl` / `ashmem_mmap` / `ashmem_llseek` 三处独立 `ldr ?, [x0, #0xd0]` |
| `FILE_FOP_OFF` | `0x28`（不变） | `__fput` 反汇编：`f_path +0x10`、`f_inode +0x20`、`f_count +0x38`、`f_mode +0x44` ⇒ f_op 仍为 0x28 |
| `TASK_REAL_CRED_OFF` / `TASK_CRED_OFF` | `0x9d0`/`0x9d8` → **`0x7f8`/`0x800`** | `selinux_getprocattr` 的 `add x10,x0,#0x7f8` + `ldr x8,[x8,#0x800]`；`getresuid` 的 `ldr x19,[x22,#0x800]` 复核 |
| `TASK_PID_OFF` | `0x818` → **`0x640`** | task_struct 统一位移 −0x1d8（real_cred/cred/thread_pid 三处独立同位移） |
| `TASK_COMM_OFF` | `0x9e8` → **`0x810`** | 同上 |
| `TASK_PI_BLOCKED_ON_OFF` | `0xad8` → `0x900` | 同上（当前未用） |
| `CRED_SECURITY_OFF` | `0x78`（不变） | `selinux_getprocattr` 的 `ldr x8,[x8,#0x78]` |
| `TAS305_CAP_LAST` | `41` → **`40`** | 实机 `prctl(PR_CAPBSET_READ)` 扫描：`last_cap=40`、mask `0x1ffffffffff`；新内核去掉了原厂 vendor cap |

## 3. 源码改动（本适配轮）

| 文件 | 改动 |
|---|---|
| `source/target.h` | 上述全部偏移 + `TAS305_BUILD/FINGERPRINT/PROC_VERSION` 三条 pin 串 |
| `source/krw_broker.c` | `ALIAS_FALLBACK`：`memstart=0`、`kimage_voffset=text−0x80000`（绕开两个已移位的数据符号） |
| `source/taskcred_capture.c` | perf 掩码加 x19/x22（记录 56→72 B）；uid 窗口 `0xf14e4..0xf1518`、`task=x22 cred=x19`；第二相位改用同一 syscall/窗口（capget 在新 build 的 cred 不进采样寄存器） |
| `source/stack_capture.c` | perf 掩码加 x22（记录 72→80 B，`v[10]`）；修 `observe()` 索引错位（`sp[8] pc[9]`）；窗口成对判定放宽为「单侧命中 + 内核指针」，唯一性仍由 `values_ok`（≥3 同站点票）保证；`MAX_CALLS` 30 万→300 万 |
| `source/sid_leak.c` | 采样调用 20 万→200 万（SID 门 votes 1→19/17，由不稳定变稳定） |
| `source/root_tail.c` | 静态断言 `TAS305_CAP_LAST > CAP_LAST_CAP` → `>=` |
| `source/magisk_v31_1_manager_auth_contract.h` | `MAGISK_AUTH_TAS305_CAP_LAST` 41→40 |
| `diagnostics/sid_probe.c` | `PERM_STATE_OFF=0x3e12ac8`；`state.policy` 运行时自适应候选偏移 |
| `tools/oneclick/glboot.sh`、`tools/toolbox/payload/glboot.sh` | scratch 偏移参数化，默认 `0x3c7f000` |

## 4. 实机证据（boot 级，随重启失效）

```
FINAL_SIGNAL_GATE bionic_fdtrack=accepted                                  ✓
FINAL_SHELL_GATE  dev=64773 ino=31430641 mode=755 size=307792              ✓
FINAL_TARGET_GATE exact build=104.2.0.120SP1C00 domain=u:r:shell:s0        ✓
PERF_LEAK text=0xffffffddb8480000                                          ✓
FINAL_BIND ashmem=/dev/ashmem… file=0x… area=0x… fake_fops=0x…             ✓
uid samples=1582… gated=39..79 unique=1 top_task/top_cred                  ✓
CROSS=consistent (uid/capget 双相位同 task 同 cred)                         ✓
TASKSEC_CAPTURE … hits=17..43 ok=1                                         ✓
SID_RESOLVE shell=1912 / installd=1342 ok=1                                ✓
FINAL_CAP_GATE ret=0 mask=0x1ffffffffff last_cap=40                        ✓
FINAL_EVIDENCE task/cred/tasksec/shell_sid/installd_sid/last_cap            ✓
PHASE uid/futex/B1/B2/B3 ok=1                                              ✓
CROSS task_getresuid == task_wait                                          ✓
RESULT=same_thread_geometry_consistent  (w_reuse 校准)                      ✓
```

待补：`KRW_BROKER_IDENTITY_GATE phase=arm ok=1`、`sid_probe --permissive` 成功、tmpfs 挂载、Magisk 部署与 `su -c id` 的 uid=0 回执。

## 5. 回滚说明

本适配的全部写入都是 **boot 级内存态**，不触碰任何分区：

1. **回滚 = 重启**。重启后 `selinux_state.policy`、伪造 fops、tmpfs 挂载、magiskd 全部消失；
2. 若不重启而想立即撤销 SELinux 改动：`sid_probe --rollback` / `--avcflush`（注意：`--avcflush` 会消耗 broker 请求预算并可能使 broker 失效，仅在确定不再需要时使用）；
3. 设备侧只写 `/data/local/tmp/gl305/`（可随时 `rm -rf`），不写 `/system`、`/vendor`、`boot`、`vbmeta`；
4. Magisk 的 `magiskd` 运行在内存 tmpfs 上，重启即无；
5. 全程 `ro.boot.flash.locked=1`、AVB GREEN 不变；无任何降级/刷机动作。

### 失败即停的护栏（本次适配中新验证）

- `FINAL_TARGET_GATE` 用 build/fingerprint/`/proc/version` 三重比对，任一项不符即在写内核之前退出（在新固件上实测 `refused build=0 fingerprint=0 kernel=0`）；
- `PERM_INFO` 拒绝 `nprim` 不在 `[200,8192]` 或 sidtab 指针不合理的 policydb；
- scratch 页使用前强制 4×64 B 全零校验；
- `glboot.sh` 在 permissive 失败时返回 3，不进入挂载阶段。

## 6. 追加静态核验（cred 布局，第三轮离线）

| 字段 | 新值 | 证据（新镜像反汇编） |
|---|---|---|
| `CRED_CAP_EFFECTIVE_OFF` | `0x38` | `cap_capable`(0x8d1ad8) @0x8d1b48：`ldr w8,[x8,#0x38]` |
| `CRED_SECUREBITS_OFF` | `0x24` | `cap_task_prctl`(0x8d2b64)：`ldr w8,[x21,#0x24]` + `ldrb w8,[x21,#0x24]` |
| `CRED_CAP_AMBIENT_OFF` | `0x48` | `cap_bprm_creds_from_file`(0x8d2024)：`ldr x10,[x21,#0x48]` |
| `TASK_CRED_OFF` | `0x800`（第三次独立确认） | `cap_capset`(0x8d1ec0) @0x8d1edc：`ldr x24,[x8,#0x800]` |
| `CRED_SECURITY_OFF` | `0x78` | `selinux_getprocattr`：`ldr x8,[x8,#0x78]` |
| `cred->user_ns` | `0x88` | `getresuid`/`cap_capable` 多处 `ldr x?,[cred,#0x88]` |

cap 槽位连续性（0x28 inheritable / 0x30 permitted / 0x38 effective / 0x40 bset / 0x48 ambient）与 5.10 源码一致，
`CRED_SIZE=0xa8` 维持不变（仅用于边界检查）。
---

## 7. 最终状态（2026-12-06 14:0x）— 适配边界

### 7.1 已达成（实机，逐项有日志）

| 阶段 | 结果 |
|---|---|
| `FINAL_TARGET_GATE` | `exact build=104.2.0.120SP1C00 domain=u:r:shell:s0` ✓ |
| `FINAL_BIND` | 伪造 fops 绑定成功（ashmem fops/misc + 9 个 CFI 跳板正确） |
| `FINAL_EVIDENCE` | `task/cred/tasksec` + `shell_sid=1909/1912` + `installd_sid=1341/1342` + `last_cap=40` ✓ |
| `FINAL_CAP_GATE` / `FINAL_MMAP_MODEL_GATE` / `FINAL_BOOT_GATE` | 全部 ret=0 ✓ |
| 采样五相位 | `uid/futex/B1/B2/B3 ok=1`，`gated=39…258` |
| `RESULTS` | `same_thread_geometry_consistent` ✓ |
| `FINAL_REQUEUE` | `ret=-1 errno=35` = **EDEADLK**（链期望的成功值）✓ |
| 等待线程 | `wait_return ret=-1 errno=110` = ETIMEDOUT（期望值）✓ |

### 7.2 未达成 —— 崩在"假写"原语（select 阶段）

```
WREUSE select_enter
WREUSE select_return ret=0 errno=0      ← pselect6 返回 0
→ 内核 panic，设备自动重启
```

`w_reuse.c` 的 `fill_sets()` 把伪造 rb_node 的三个指针放进 `out->words[1..3]`，
并设 `in->words[4] = 1<<63`（fd 319）走"40 字节小路径"，用 `pselect6(320, …)` 把值送进内核。
这条路径依赖华为魔改过的 `core_sys_select()` 具体行为（旧 build 可用），
新 build 上返回 0（无 fd 就绪）并随后 panic ⇒ **该原语需要按新内核重写**，不是偏移问题。

### 7.3 结论

- **偏移层 / 采样层 / futex PI 层：适配完成**（这是本任务的主体，26 个常量 + 4 个模块）；
- **假写原语（select → 伪造 fops → kRW）：未适配**，需重写，预估 6–10 小时且不保证成功；
- 因此 `KRW_BROKER_IDENTITY_GATE phase=arm` 及 permissive/tmpfs/Magisk/su **均未执行**（无 kRW）。

### 7.4 回滚

适配过程全部为 **boot 级内存态**：不写 `/system`、`/vendor`、`boot`、`vbmeta`，`flash.locked=1` 与 AVB 状态不变。
回滚 = 重启；设备侧只新增 `/data/local/tmp/gl305/`（可 `rm -rf`）。
若需回到已验证可用的 build：`103.0.0.305C00` 的偏移表在 `source/target.h.bak_305`，
该 build 上整链 + MT 授权 + `su -c id` 已在本会话实机跑通。