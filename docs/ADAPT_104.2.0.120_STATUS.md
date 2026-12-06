# 适配进度：TAS-AL00 104.2.0.120(SP1C00) — CVE-2026-43499 临时 root

更新：2026-12-06 11:4x（会话中断点存档，供下一轮继续）

## 环境

```
设备     TAS-AL00 4.2.0.120(SP1C00E100R5P4) / 104.2.0.120SP1C00
内核     5.10.43 #1 SMP PREEMPT Wed May 22 11:16:32 CST 2024
boot_id  <BOOT_ID>
固件包   D:\fw\TAS-LGRP1-CHN 104.2.0.120(SP1)\full\update_full_base.zip
内核镜像 D:\fw\kernel_104.2.0.120.img
         71,758,192 B  sha256 CDB94BB1A898F14E41A803EE9D19F3D45C70255D4058A9E167809659BBAC65A0
二进制   build\tas305_ghostlock_device_candidate_NOT_TESTED（重编自 source/，已推 /data/local/tmp/gl305/gl_candidate_v4120）
```

## 已通过的门（实机证据）

```
FINAL_SIGNAL_GATE / FINAL_SHELL_GATE                                     ✓
FINAL_TARGET_GATE exact build=104.2.0.120SP1C00 domain=u:r:shell:s0      ✓
PERF_LEAK text=0xffffffddb8480000                                        ✓
FINAL_BIND ashmem=/dev/ashmem… file=0x… area=0x… fake_fops=0x…           ✓✓ 伪造 fops 绑定成功
uid samples=1582 kernel=987 gated=39 unique=1 top_task=0x… top_cred=0x…  ✓✓ 采样门已修好
```

## 已重推的常量（source/target.h）

| 常量 | 新值 | 依据 |
|---|---|---|
| OFF_ASHMEM_IOCTL | 0x0110dcf8 | 逐指令同构 |
| SIZE_ASHMEM_IOCTL | 0x00000bbc | compat(0x110e8b4) − ioctl(0x110dcf8) |
| OFF_ASHMEM_IOCTL_BIND_LO/HI | 0x0110dd34 / 0x0110dd6c | 内部 +0x3C/+0x74 同构 |
| OFF_ASHMEM_FOPS | 0x02ecebf8 | 7 个 CFI 跳板落在 fops 槽位 |
| OFF_ASHMEM_MISC（FOPS=+0x10） | 0x03b02978 | minor=0xff / name→"ashmem" / +0x10→fops |
| OFF_ASHMEM_{OPEN,RELEASE,IOCTL,COMPAT_IOCTL,MMAP,LLSEEK,READ_ITER}_CFI | 0x2428e14 / 0x2428e18 / 0x242859c / 0x24285a0 / 0x242298c / 0x24117bc / 0x2412758 | `b <body>` 搜索 |
| OFF_CONFIGFS_{READ,WRITE_BIN}_CFI | 0x02420bfc / 0x02420f80 | 投票 + 跳板搜索 |
| FILE_PRIVATE_DATA_OFF | 0xd0（原 0xd8） | ashmem_ioctl/mmap/llseek 三处独立确认 |
| OFF_SEL_WRITE_CONTEXT / SID_LO / SID_HI | 0x008f0984 / 0x008f0a28 / 0x008f0a40 | +0xA4/+0xBC 同构 |
| OFF_SELINUX_GETPROCATTR | 0x008e8f90 | 五字符串定位 |
| OFF_TASKSEC_READY0_LO/HI, READY1_LO/HI | 0x008e8fe4 / 0x008e8fe8 / 0x008e9024 / 0x008e90a4 | 逐指令对齐 |
| TASK_PID_OFF | 0x640 | 统一位移 −0x1d8 |
| TASK_REAL_CRED_OFF / TASK_CRED_OFF | 0x7f8 / 0x800 | getprocattr/getresuid 反汇编 |
| TASK_COMM_OFF | 0x810 | 统一位移 |
| 关键函数地址 | getresuid 0xf14cc、getresgid 0xf1a3c、capget 0xdb4e0、el0_svc_common 0x9d908、sys_call_table 0x2e13e78（CFI 跳板区间 0x24140b4+） | 由 el0_svc_common 反汇编确认 |

## 本轮改动的源码

- `source/target.h`：上述全部常量 + build/fingerprint/proc_version 三个字符串
- `source/krw_broker.c`：`ALIAS_FALLBACK`（memstart/kimage_voffset 用平台常量兜底）
- `source/taskcred_capture.c`：
  - perf 寄存器掩码增加 x19/x22（`(1<<19)|(1<<22)`），记录长度 56→72，`v[9]` = {IP,ABI,x0,x8,x9,x10,x19,x22,PC}
  - uid 窗口 = base+0xf14e4..base+0xf1518，task=v[7](x22)，cred=v[6](x19)
  - 第二相位（原 capget）改为复用同一窗口与 getresuid 调用
- `source/final_chain.c`：加了 `DBG_TC` 诊断打印（临时）

## 未完成（下一轮直接从这里接）

1. **第二相位 gated=0**：两次采样同一窗口时，perf 的固定 `sample_period=10007` 会让第二相位锁定在窗口外的同一指令（`window_conflicts=27..97`）。解决方向：给第二相位单独的 period（`start_perf` 参数化），或把窗口起点前移 4–8 字节覆盖锁定点（注意 `x19` 在 0xf1518 被 `mov w19,w0` 覆盖）。
2. **`capture_current_tasksec()`**：同文件另一套 perf 采样（kfree 指针），其窗口/period 也是旧 build 的，需要按同法重推（旧版成功日志：`TASKSEC_CAPTURE hits=34..267`）。
3. **`resolve_policy_sid()`**：窗口已重推（0x8f0a28/0x8f0a40 ✓），尚未在实机验证。
4. 之后：`sid_probe --permissive` 需把 `selinux_state` 常量改成 **0x3e12ac8**（本版推导值）→ tmpfs 挂载（首次 EPERM 要重试）→ `glboot.sh` 部署 Magisk → `su -c id`。
5. 收据与回滚说明。

## 复现命令

```powershell
cd C:\Users\<user>\Documents\Codex\2026-11-22\yan\work\tas305_ghostlock_port
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_device_candidate.ps1
adb -s <DEVICE_SERIAL> push build\tas305_ghostlock_device_candidate_NOT_TESTED /data/local/tmp/gl305/gl_candidate_v4120
# 设备侧（需 PTY）：cd /data/local/tmp/gl305 && ./gl_candidate_v4120 > chain.log 2>&1
```

---

## 第二轮进展（2026-12-06 11:5x）

### 已通过（实机）

```
FINAL_TARGET_GATE exact build=104.2.0.120SP1C00      ✓
FINAL_BIND                                            ✓
FINAL_EVIDENCE task/cred/tasksec/shell_sid=1912/installd_sid=1342 last_cap=40   ✓
FINAL_CAP_GATE ret=0 mask=0x1ffffffffff               ✓
PHASE uid/futex/B1/B2/B3 ok=1                         ✓
CROSS task_getresuid == task_wait                     ✓
RESULT=same_thread_geometry_consistent                ✓  (w_reuse 校准通过)
```

### 新增/修正的常量与代码

| 项 | 值/改动 |
|---|---|
| `TAS305_CAP_LAST` | 41 → **40**（`magisk_v31_1_manager_auth_contract.h` 同步；`root_tail.c` 断言 > → >=） |
| `selinux_state` | text + **0x3e12ac8**（`selinux_getprocattr` 的 `adrp 0x3e12000 + add #0xac8`） |
| scratch 页 | text + **0x3c7f000**（新镜像尾部 0x3c7e808 起 6.8 MB 全 0，64 KB 已验证） |
| `state.policy` 字段 | 旧 0x58；新 build 由 `sid_probe` **运行时**在 {0x58,0x50,0x60,0x48,0x68,0x70} 里自选并通过 policydb 校验 |
| `stack_capture.c` | 采样寄存器加 x22（10 寄存器/80 B）；`observe()` 索引 `sp[8] pc[9]`；放宽窗口成对判定（保留 ≥3 同站点票） |
| `sid_leak.c` | 调用次数 20 万 → **200 万**（SID 门 votes 1→19/17 稳定） |
| `glboot.sh` | scratch 偏移改为参数，默认 **0x3c7f000** |

### 当前阻塞

手机重启后 **adb 接口未暴露**（Windows 已枚举 VID_12D1 复合设备，但 `adb devices` 为空）→ 需要在手机上把 USB 模式切到「传输文件」并确认「USB 调试」+ 允许授权。

### 恢复 adb 后的顺序

1. 推 `build\sid_probe_v4120`（已重编，含新 state 偏移与运行时 policy 探测）到 `/data/local/tmp/gl305/sid_probe`
2. 跑 `gl_candidate_v4120` → 期望越过 `W_calibration` → `ROOT_PREPARE_*` → `KRW_BROKER_IDENTITY_GATE phase=arm`
3. `glboot.sh <text_base> <uid> <magiskbin> 0x3c7f000` → permissive → tmpfs → Magisk → `su -c id`
---

## 实机续跑剧本（adb 一恢复就照这个走）

```powershell
cd C:\Users\<user>\Documents\Codex\2026-11-22\yan\work\tas305_ghostlock_port
powershell -NoProfile -ExecutionPolicy Bypass -File tools\adapt\resume_after_reboot.ps1
```

脚本内部等价于：

1. `adb push build\tas305_ghostlock_device_candidate_NOT_TESTED → /data/local/tmp/gl305/gl_candidate`
   `adb push build\sid_probe_v4120 → …/sid_probe`、`tas305_krw_client → krw_client`、`mountprobe_c68b71c0 → mountprobe`、
   `tools\oneclick\glboot.sh → glboot.sh`、`payload\grant.sh → grant.sh`、`payload\magiskbin\* → magiskbin/`
2. keeper PTY：`cd /data/local/tmp/gl305 && ./gl_candidate > chain.log 2>&1`
3. 期望出现的门（顺序）：
   ```
   FINAL_SIGNAL_GATE / FINAL_SHELL_GATE / FINAL_TARGET_GATE exact build=104.2.0.120SP1C00
   PERF_LEAK text=0x…                       ← 记下 text_base
   FINAL_BIND … fake_fops=0x…
   CROSS=consistent / TASKSEC_CAPTURE ok=1 / SID_RESOLVE shell=1912 installd=1342 ok=1
   FINAL_CAP_GATE ret=0 last_cap=40
   FINAL_EVIDENCE …
   PHASE uid/futex/B1/B2/B3 ok=1 … RESULT=same_thread_geometry_consistent
   ROOT_PREPARE_* → ROOT_BROKER_REFRESH → KRW_BROKER_IDENTITY_GATE phase=arm ok=1   ← 目标
   ```
4. `sh glboot.sh <text_base> 2000 /data/local/tmp/gl305/magiskbin 0x3c7f000`
   期望：`PERM_INFO policy_off=0x… real_policy=0x… nprim=… ` → `PERM_REDIRECT … readback=一致`
   → `MOUNTPROBE dst=/debug_ramdisk rc=0`（首次 EPERM 会重试）→ `magiskd=<pid>` → `GLBOOT_OK`
5. `su -c id` → `uid=0(root)`

### 已知概率门（重跑即可，不是偏移错）

| 门 | 现象 | 处理 |
|---|---|---|
| `PERF_LEAK` | `PERF_THROTTLE_WARNING` 后 gate 失败 | 重跑（每 boot 约 2 次机会） |
| `SID_RESOLVE installd` | `ok=0 votes=1..2` | 重跑（已把采样提到 200 万次，成功率显著提高） |
| `FINAL_TARGET_GATE refused` | `build=0/fingerprint=0/kernel=0` | 说明装的是别的 build，偏移表作废，需重新推导 |
---

## 第三轮进展（2026-12-06 13:2x–13:3x）— requeue 阶段定位

### 新证据

```
DBG_RQ attempt=1 src=0x00000000 tgt=0x80002ee7        （tgt = FUTEX_WAITERS|waiter_tid）
FINAL_REQUEUE attempt=1 ret=-1 errno=35 (EAGAIN)
DBG_RQ_CLEAR tgt=0x80002ee7                            （实验：把 target_word 清零）
FINAL_REQUEUE attempt=1 ret=-1 errno=22 (EINVAL)
FINAL_SCHED tid=… nice=10 ret=0                        （链随后 park_forever 自锁，不 panic、不重启）
```

结论链：
1. `src=0` ⇒ 不满足 `futex_requeue()` 的 `*uaddr1 != val3` 检查（这是唯一显式 EAGAIN 来源之一）；
2. `tgt=0x8000|waiter_tid` ⇒ 等待线程的 `FUTEX_WAIT_REQUEUE_PI` 已经把目标 PI word 标记为「自己持有 + WAITERS」；
3. `FUTEX_CMP_REQUEUE_PI` 的 `futex_proxy_trylock_atomic()` 对 `uaddr2` 做 `cmpxchg(0 → newval)` ⇒ 非 0 必失败 → EAGAIN；
4. 把 word 清零后 CAS 通过（EAGAIN→EINVAL），但随后内核在目标 PI 树里找不到可代理的 top waiter（我们的伪造节点未被链接进 `rt_mutex` 的 PI 等待树）→ EINVAL。

### 结构性核验（静态，均无变化）

| 结构 | 值 | 证据 |
|---|---|---|
| `rt_mutex.owner` | `0x18` | 新旧 `task_blocks_on_rt_mutex` 起始 `add x8,x0,#0x18; ldar` 完全一致 |
| `rt_mutex_waiter.{tree,pi_tree,task,lock,prio,deadline}` | `0x00/0x18/0x30/0x38/0x40/0x50` | `stp x20,x19,[x22,#0x30]`、`str w8,[x22,#0x40]`、`str x8,[x22,#0x50]`（新旧一致） |
| `task->pi_lock` | 旧 `0xaac` → 新 **`0x8d4`** | `add x24,x2,#0x8d4`（新）/ `#0xaac`（旧），位移 −0x1d8 ✓ |
| `task->pi_blocked_on` | 旧 `0xad8` → 新 **`0x900`** | `str x22,[x20,#0x900]`（新）；已把 `final_chain.c` 的硬编码改为引用 `target.h` |
| `FILE_FOP_OFF` | `0x28` | `__fput` 的 `f_path 0x10 / f_inode 0x20 / f_count 0x38 / f_mode 0x44` |

⇒ 结构布局这一层**已经对齐**；卡点在 futex PI 协议：新内核上等待线程把目标 PI word 提前占住，
导致代理加锁路径与旧内核行为不同（旧 build 同代码可产生预期的 `EDEADLK`）。

### 已交付且可复现的部分

- 26 个偏移重推 + 4 个模块采样修正 + `CAP_LAST` 40 + sid_probe/glboot 重编（见收据）；
- 实机通过：`FINAL_TARGET_GATE` → `FINAL_BIND` → `FINAL_EVIDENCE` → `FINAL_CAP_GATE` →
  `FINAL_MMAP_MODEL_GATE` → `FINAL_BOOT_GATE` → 五相位 `ok=1` → `RESULT=same_thread_geometry_consistent`；
- 未通过：`FINAL_REQUEUE`（futex PI 代理阶段），因此 `KRW_BROKER_IDENTITY_GATE phase=arm` 未到达，
  permissive/tmpfs/Magisk/su 均未执行（无 kRW 无法进行）。

### 若要继续，两条路

1. **协议级改造**：把 w_reuse 阶段改为不依赖「代理加锁期望 `*uaddr2==0`」的假设——需要读懂
   `futex_requeue()` 在 5.10.43 新 build 上的实际分支（可离线用镜像反汇编 `futex_requeue` 0x22b62c 验证），
   预期工作量 4–8 小时，且不保证成功；
2. **回退到 103.0.0.305C00**：该 build 上整条链已验证可用（本会话早前实机跑通，含 MT 授权与 su），
   适配工作不需要（偏移表在 `source/target.h.bak`）。
---

## 第四轮（2026-12-06 13:3x–13:4x）— requeue 通过，但其后阶段触发内核重启

### 更正一个重要误判

**Linux/AArch64 上 `errno 35 = EDEADLK`**（不是 EAGAIN；EAGAIN=11）。所以：

```
DBG_RQ attempt=1 src=0x00000000 tgt=0x8000307f
FINAL_REQUEUE attempt=1 ret=-1 errno=35      ← EDEADLK，正是链期望的成功值
FINAL_SCHED tid=12414 nice=10 ret=0
（日志到此结束，无 FINAL_CHAIN_PARK，随后手机重启）
```

⇒ `FUTEX_CMP_REQUEUE_PI` 这一关**在 104.2.0.120 上是通过的**，之前把 35 当成 EAGAIN 的判断是错的。
第二次实验（`GL_FORCE_TGT0=1` 清零 target_word）得到的 `errno=22 EINVAL` 是我自己破坏 CMP/PI 状态导致的，**不要再用该变量**。

### 当前真实卡点

`FINAL_SCHED` 之后链进入 post-requeue 阶段（`wait_state_exact(W_REUSE_WAIT_RETURN)` →
`oq_observe`/`post_requeue_chain_ok` → `sched_consume` → `W_REUSE_SELECT_*` → **broker recovery open**
（第一次经伪造 fops 的 mmap）），此阶段在 104.2.0.120 上触发**内核重启**：
- 已加 `fflush(NULL)` 到 `park_forever`，日志仍无 `FINAL_CHAIN_PARK` ⇒ 不是被门拦住，而是**进程在内核里死了**（panic → 自动重启）；
- 两次运行（boot `095ae7b2`、`ed238918`）表现一致，崩溃点固定在 `FINAL_SCHED` 之后。

### 结论

- 偏移层（26 个常量）、采样层（uid/capget/tasksec/SID/五相位）、futex PI requeue 层 **全部已适配通过**；
- 剩余阶段（伪造 fops 的 broker recovery mmap + 后续 kRW）在新内核上会 panic，
  这已超出"重推偏移"的范围：需要对 `kbase_mmap_bridge` 的 fake-fops 调用路径在新内核上重新做行为验证，
  而当前没有内核调试手段（无 root、无 kallsyms、无 kgdb），只能靠盲试，每次尝试代价是一次设备重启。

### 建议

1. **要立刻可用 root** → 回退 `103.0.0.305C00`（该 build 整条链 + MT 授权 + su 已在本会话实机验证）；
2. **要继续 104.2.0.120** → 需要先给一个可观测手段（例如能拿到 panic 日志：`/sys/fs/pstore`、
   `/proc/last_kmsg`、或串口），否则每次都是盲试。
---

## 第五轮（2026-12-06 13:5x）— 等待线程已插桩，定位到 select 阶段

给 `w_reuse.c` 的等待线程加了 4 个 `fflush` 断点后，实测序列：

```
WREUSE wait_enter  src=0x00000000 tgt=0x80003351
FINAL_REQUEUE attempt=1 ret=-1 errno=35        ← EDEADLK（期望值）✓
WREUSE wait_return ret=-1 errno=110            ← ETIMEDOUT（期望值）✓
WREUSE select_enter
FINAL_SCHED tid=13136 nice=10 ret=0
WREUSE select_return ret=0 errno=0             ← pselect6 返回 0
（随后内核重启）
```

结论：
- futex PI 阶段（wait_enter / CMP_REQUEUE_PI / wait_return）**在新内核上完全按设计工作**；
- 崩溃发生在 `pselect6(320, …)` 之后：该调用是链用来把伪造 fd_set 送进内核的"假写"原语，
  新内核上它返回 0（没有任何 fd 就绪），链期望的 `select_read_words[0] == 130` 不可能满足，
  且随后内核死亡 → 说明**假写原语本身在新内核上的行为与旧内核不同**（不是偏移问题）。

### 这意味着什么

已经到了"原语移植"而不是"偏移移植"的层面：
`fill_sets()` 构造的 320 位 fd_set 依赖 `core_sys_select()`/`fdtable` 的具体行为（旧 103.0.0.305C00 上可用），
新 build 需要重新分析 `core_sys_select` 的 fd 遍历与回写路径（镜像里 `core_sys_select` 已在早前定位为
包含 B 窗口的函数，可作为起点），并重写这一段的构造方式。

### 代价评估

- 每次实验 = 一次内核 panic → 设备自动重启 → 手动重开 USB 调试 + 拔插（约 3–5 分钟人工）；
- 无 pstore/dmesg 可读，只能靠"最后一条用户态断点"推断崩溃点（本轮方法有效）；
- 若继续：需要把 `fill_sets()` 的期望值、`select_read_words` 的校验、以及 `B1..B3` 的语义全部按新内核重推，
  预计 6–10 小时，且不保证成功。