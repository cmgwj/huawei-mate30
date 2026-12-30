> **多机型版本说明（2026-12-30）**：本仓库是 2026-12-06 的 TAS-AL00 快照。当前 10 版本设备工具箱覆盖 **TAS-AL00 / NOH-AN80 / DCO-AL00**，见 https://github.com/cmgwj/TAS305-GhostLock-TempRoot （Release: toolbox-20261230-10ver）。

# TAS-AL00 临时 Root 研究工具链（CVE-2026-43499 / GhostLock 链）

华为 Mate 30（TAS-AL00 / Kirin 990）上的**临时（boot 级、内存态）root** 研究工具链：
通过 `ashmem` + 伪造 `file_operations` 的 kRW 原语，改写 `task_security_struct` / `cred` 取得 uid 0，
再把 Magisk 跑在 `/debug_ramdisk` 的 tmpfs 上。**不修改任何分区**（`ro.boot.flash.locked` 与 AVB 状态不变）。

> 本仓库是安全研究用代码与实验记录。仅用于你自有的设备与授权环境。

---

## 1. 已验证状态

| 目标 build | 内核 | 状态 |
|---|---|---|
| `103.0.0.305C00`（`TAS-AL00 3.0.0.305(C00E300R5P8)`） | 5.10.43（2023-07-06） | ✅ 整链跑通：`su -c id` → `uid=0(root)`，Magisk 31.1 常驻，MT 管理器授权可用 |
| `104.2.0.120SP1C00`（`TAS-AL00 4.2.0.120(SP1C00E100R5P4)`） | 5.10.43（2024-05-22） | ⚠️ 部分适配：偏移层/采样层/futex PI 层全部通过（见 §6），卡在“假写”原语（`pselect6` → 伪造 fops），会触发内核 panic |

## 2. 目录结构

```
source/          链本体（C，静态链接，跑在 shell 域 uid 2000）
  final_chain.c       主链：门 → bind → 证据采集 → w_reuse 校准 → requeue → broker
  krw_broker.c        页级 kRW broker（magic 0x4b525733，READ 4096 / WRITE 256）
  taskcred_capture.c  perf 采样取 (task, cred)
  stack_capture.c     perf 采样取 (task, waiter, fdset) 三相位几何
  tasksec_capture.c   perf 采样取 task_security_struct 指针
  sid_leak.c          selinuxfs 写入路径采样取 SID
  w_reuse.c           futex PI 等待线程与 requeue 协作
  oq_staging.c        owner/queue 线程观测
  target.h            全部 build 相关常量（唯一需要按 build 重推的文件）
diagnostics/    只读探针与适配套件
  sid_probe.c         SID 探测 / --permissive（伪造 policydb）/ --rollbackavc 等
  mountprobe.c        直接 mount(2)（绕开 toybox 的 SELinux 检查）
  appside.c appsu.c   应用域可行性探针、以任意 uid 发起 su
  collect_fingerprint.sh   换 build 后 15 秒采集指纹
  scan_update_app.py 从华为 UPDATE.APP 里雕刻 gzip 内核镜像
  match_symbols.py / derive_target*.py / find_data_refs.py / locate_getprocattr.py
                      跨 build 符号迁移与偏移推导（多窗口投票 + CFI 跳板搜索）
  derive_windows.py   采样窗口迁移
  trace_probe.py      参考实现（LIO-AN00-Root，GPL-3.0）：sched_blocked_reason 侧信道
  resume_after_reboot.ps1  一键：推 payload → 跑链 → 取 text_base → glboot → 验 su
tools/          一键脚本与 Windows 工具箱
  oneclick/           oneclick.ps1 + glroot.sh + glboot.sh（设备侧 permissive→tmpfs→Magisk）
  GhostRootToolbox.ps1 / GhostRootLib.ps1       WinForms 工具箱（9 个动作）
  ToolboxDesktop.ps1 / .Root.ps1 / .xaml        WPF 桌面版（临时 Root 面板）
  grant.sh            Magisk 策略写入（避免 adb 拆词）
  设备工具箱.bat / 工具箱.bat
build_scripts/   构建脚本（NDK clang，见 §4）
docs/            收据、移植手册、HiSuite 逆向笔记、104.2.0.120 适配记录
```

## 3. 使用前提

- 设备为 TAS-AL00，`ro.build.version.incremental` 必须与 `source/target.h` 里
  `TAS305_BUILD` 完全一致（链的第一道门 `FINAL_TARGET_GATE` 会三重比对 build/fingerprint/`/proc/version`，
  不匹配则在写内核前退出）；
- 通过 `adb shell`（uid 2000，域 `u:r:shell:s0`）运行，**必须带 PTY**（链需要选择目标 task）；
- 需要已解锁的开发者选项与 USB 调试；无需解锁 bootloader；
- Magisk 二进制放在设备 `/data/local/tmp/gl305/magiskbin/`（`magisk`、`magiskpolicy`、`busybox`、
  `magiskboot`、`magiskinit`），可用官方 Magisk 31.1 APK 解包得到。

## 4. 构建

`build_scripts/build_device_candidate.ps1`（Windows + Android NDK r30）：

```
aarch64-linux-android35-clang.cmd -static -O2 -Wall -Wextra -Werror -pthread -Isource \
  source/device_candidate_main.c source/final_chain.c source/krw_broker.c source/globals.c \
  source/perf_leak.c source/memstart_capture.c source/kbase_mmap_bridge.c \
  source/kbase_page_access.c source/sid_leak.c source/ashmem_seed.c source/ashmem_bridge.c \
  source/root_tail.c source/stack_capture.c source/taskcred_capture.c source/tasksec_capture.c \
  source/w_reuse.c source/oq_staging.c -o build/tas305_ghostlock_device_candidate
```

`build_scripts/build_scoped_sid_probe.ps1` 构建 `diagnostics/sid_probe.c`（`--permissive` 等模式）。

## 5. 运行顺序（设备侧）

```
adb push <candidate> /data/local/tmp/gl305/gl_candidate
adb shell "cd /data/local/tmp/gl305 && ./gl_candidate > chain.log 2>&1"     # 需要 PTY
# 记下 chain.log 里的 text=0x...（本 boot 的 KASLR 基址）
sh /data/local/tmp/gl305/glboot.sh <text_base> 2000 /data/local/tmp/gl305/magiskbin <scratch_off>
# glboot 内部：sid_probe --permissive → mountprobe 挂 /debug_ramdisk → 部署 Magisk → 起 magiskd
adb shell "su -c id"        # 期望 uid=0(root)
```

`<scratch_off>` 因 build 而异（`103.0.0.305C00` = `0x410a000`，`104.2.0.120` = `0x3c7f000`）。

关键门与期望输出：

```
FINAL_TARGET_GATE exact build=<pin> boot=<boot_id> domain=u:r:shell:s0
FINAL_BIND ashmem=/dev/ashmem… text=0x… file=0x… area=0x… fake_fops=0x…
FINAL_EVIDENCE task=… cred=… tasksec=… shell_sid=… installd_sid=… last_cap=40
ROOT_BROKER_REFRESH verified … sid=… caps=0x000003ffffffffff
KRW_BROKER_IDENTITY_GATE phase=arm ok=1
```

## 6. 换 build 时的适配流程（已在 104.2.0.120 上走通大半）

1. **取镜像**：`scan_update_app.py` 从 `UPDATE_APP` 里雕出 gzip 内核 → ARM64 Image；用
   `collect_fingerprint.sh` 对比手机 `/proc/version` 确认一致性。
2. **符号迁移**：`match_symbols.py` / `derive_target2.py`（多窗口投票）→ CFI 跳板（`b <body>` 搜索）→
   `ashmem_fops` / `ashmem_misc`（跳板指针指纹 + `minor/name/fops` 三重校验）。
3. **结构偏移**：反汇编 `__fput`（`f_op 0x28`）、`selinux_getprocattr`（`TASK_CRED`/`REAL_CRED`）、
   `task_blocks_on_rt_mutex`（`pi_lock`/`pi_blocked_on`）、`cap_*`（cred 各 cap 槽位）。
4. **采样窗口**：`derive_windows.py` + `locate_getprocattr.py`；必要时给 perf 掩码加寄存器
   （104.2.0.120 上 getresuid 的 task/cred 落在 x22/x19，记录长度要跟着从 56/72 改到 72/80）。
5. **实机验证**：按 §5 跑，逐门比对。

`docs/ADAPT_104.2.0.120_STATUS.md` 里有 104.2.0.120 上每一步的实测证据与最终卡点
（`pselect6` 假写原语在新 build 上返回 0 并触发 panic，尚未适配）。

## 7. 回滚

全部写入均为 **boot 级内存态**：`selinux_state.policy` 指向的伪造 policydb、伪造 fops、
`/debug_ramdisk` 的 tmpfs、`magiskd` 都在内存里，**重启即消失**。
设备侧只新增 `/data/local/tmp/gl305/`（可 `rm -rf`）。不写 `/system`、`/vendor`、`boot`、`vbmeta`。

## 8. 依赖与致谢

- 原研究项目 [LIO-AN00-Root](https://github.com/14185638/LIO-AN00-Root)（GPL-3.0）——`diagnostics/trace_probe.py`
  取自该项目，用于 KASLR 侧信道校准；
- [Magisk](https://github.com/topjohnwu/Magisk) 31.1（GPL-3.0）—— 二进制不在本仓库内，请自行从官方 APK 解包；
- Android NDK r30（clang 12/21 均可，链本身只用 libc + syscall）。

## 9. 许可

MIT（见 `LICENSE`）。`diagnostics/trace_probe.py` 保留其原始 GPL-3.0 许可。
