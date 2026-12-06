# 升级鸿蒙后重新适配：操作清单（TAS-AL00 / CVE-2026-43499）

> 本目录工具：
> - `collect_fingerprint.sh` —— 升级前后各跑一次，采集 build/kernel/SELinux 指纹（只读）
> - `trace_probe.py` —— 参考实现（LIO-AN00 移植项目，GPL-3.0）：用 `sched_blocked_reason` 的
>   `caller`/`offset` 字段反解 KASLR base 与符号偏移，**零内核写入**，是换 build 后最快的自证手段

---

## 0. 升级前（已完成）

- 当前基线已存档：`analysis/PRE_UPGRADE_BASELINE_20261206_1020.txt`
  ```
  build      = TAS-AL00 3.0.0.305(C00E300R5P8) / 103.0.0.305C00
  fingerprint= HUAWEI/TAS-AL00/HWTAS:12/HUAWEITAS-AL00/103.0.0.305C00:user/release-keys
  kernel     = 5.10.43 #1 SMP PREEMPT Thu Jul  6 20:20:35 CST 2023  (clang 12.0.7 r416183b1)
  image      = analysis\scratch\kernel_image.bin  sha256 98B876FE…6B93  (71,125,692 B)
  ```
- 当前 build 的可用偏移（text 相对）：`selinux_state +0x03d70e00`、`selinux_avc +0x03d6f5b8`、
  `audit_initialized +0x03d51540`、`policy 字段 = state+0x58`、scratch `+0x0410a000`、`nprim 3365`。

## 1. 升级

手机「设置 → 系统和更新 → 软件更新」，或 HiSuite「系统更新」。
升级会清掉临时 root（本来就在内存里），属正常。

## 2. 升级后立即采集（15 秒）

```powershell
adb devices                                     # 确认已连上、已授权
adb shell sh /data/local/tmp/collect.sh         # 脚本我会自动推上去
```
重点看四行：
```
TAS-AL00 x.y.z.(...)          ← display.id 变了吗
1xx.x.x.xxxC00                ← incremental 变了吗
Linux version 5.10.43 ... #1 SMP PREEMPT <日期> clang 12.x.x   ← 内核 build 日期变了吗
CONFIG_* 列表                  ← ASHMEM 还在吗、MODULE_SIG_FORCE / CFI_CLANG 变了吗
```

## 3. 我要做的四步（时间：有固件 2–4 h；没固件只能先做第 1、2 步）

### ① 指纹比对
新 `uname -v` / `#1 SMP PREEMPT <日期>` / incremental / `ro.build.fingerprint` 与基线逐项对齐。
**只要内核 build 日期变了，所有偏移都必须重推**（同族不同 build 的漂移可达 ±0x4 ~ ±0x30，实测）。

### ② 补丁检查（决定生死）
用新固件的 kernel Image 反汇编以下几处，确认 CVE 是否已被修：
- `ashmem_ioctl` / `ashmem_mmap` / `ashmem_compat_ioctl` 的入口与 CFI 跳转表条目
- `ashmem_misc.fops` 的填充与 `ashmem_fops` 是否还在 `.data`
- `CONFIG_ASHMEM`、`perf_event_paranoid`、`kernel.perf_event_max_sample_rate`（sysctl 值）
如果 ashmem 被删或 fops 结构改动导致 bind 原语不可达 → 本方案在新版本上**不可用**，必须在升级前决定是否停留。

### ③ 偏移重推（新 build）
```
1) update_full_base.zip → BOOT.img → kernel Image（gzip）
2) vmlinux-to-elf → vmlinux.elf + all_syms.txt
3) 用 trace_probe.py 采集 sched_blocked_reason，反解 KASLR base 并校验 512K 对齐、
   同符号 caller-offset 恒等 → 确认符号表属于这台机
4) 重取：selinux_state / selinux_avc / audit_initialized（kallsyms 直接给）
5) 重推：state.policy 字段偏移（在 state+0x00..0x80 里找「值等于 &selinux_avc」和
   「指向线性地址且 *(u32*)(p+0x70) ∈ [200,8192]」两个指针）
6) 重推：policydb.permissive_map（policy+0x238 maps / +0x240 highbit），
   用「只改假副本的 mls，看 /sys/fs/selinux/mls 是否跟着变」反证布局
7) 重推：scratch 页（init_pg_end.._end），要求新 Image 里该区间全 0
8) 重推：ashmem fops 地址、configfs read/write 槽、init_task、rt_mutex_waiter 变体
```

### ④ 重编 + 实机验证
```
重新编译 gl_candidate（只改 target.h 的偏移）→ 推上去跑
判据：FINAL_TARGET_GATE exact … → FINAL_BIND text=0x… → phase=arm ok=1
然后：--permissive → mount tmpfs（第一次 EPERM 就重试）→ 部署 Magisk → magiskd → su
```

## 4. 你需要提供什么（越靠前越快）

| 提供物 | 价值 |
|---|---|
| 新固件包（`update_full_base` / `update.zip` / OTA 包 URL） | 我可以自己解出 Image，全部偏移可精确重推（**最优**） |
| 只给 adb：指纹 + `/proc/kallsyms` + tracefs | 能做「符号表对齐 + 侧信道校准」，但偏移仍需 Image 才能落到字节级 |
| 什么都不给（只说升级完了） | 我只能用经验漂移猜，基本不可用 |

## 5. 一句话风险

升级后如果华为修掉了这个 CVE，这套临时 root 就彻底结束；升级前的 `103.0.0.305C00` 是目前已知可用、
偏移齐全的版本——要不要保留由你决定（回退只能靠同版本官方包 / eRecovery）。
