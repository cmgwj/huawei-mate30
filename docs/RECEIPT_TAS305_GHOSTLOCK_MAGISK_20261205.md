# TAS-AL00 GhostLock → Magisk 31.1 临时 Root 收据（最终版，2026-12-06 00:00）

设备：HUAWEI TAS-AL00 / serial `<DEVICE_SERIAL>` / Linux 5.10.43 / 锁 bootloader（`ro.boot.flash.locked=1`）
唯一通道：CVE-2026-43499（ashmem bind → fake fops → kRW）。**全程未写任何分区**（boot/vbmeta/system/vendor 均未触碰）。

执行 boot：`<BOOT_ID>`（前序 `3f8ed35d…`、`484b3b45…` 的实验结论见第 6 节）

---

## 1. 目标完成情况

| # | 目标项 | 状态 | 关键证据 |
|---|---|---|---|
| 1 | 冻结 GhostLock 候选恢复 root + kRW broker（stage 3） | ✅ | `FINAL_BIND … text=0xffffffd2b1e80000`；`ROOT_BROKER_REFRESH verified … sid=1909 caps=0x000003ffffffffff`；`KRW_BROKER_IDENTITY_GATE phase=arm ok=1`；`krw_client ping → ok stage=3` |
| 2 | 重建本 boot 的 MAC 放行机制 | ✅（以**伪造 policydb** 实现，强于原 AVC hold） | `PERM_REDIRECT state.policy 0xffffff800aad5000 → 0xffffffd2b5f8a000`；`avc: denied … permissive=1`；`mount -t tmpfs` rc=0 |
| 3 | `/debug_ramdisk` tmpfs + Magisk 31.1 core + su + magiskd | ✅ | `tmpfs /debug_ramdisk rw`；`/debug_ramdisk = magisk/magiskpolicy/su/resetprop`；`pidof magiskd=21690`；`magisk -v = 31.1:MAGISK:R`；`magisk -V = 31100`；`su -c id → uid=0(root)` |
| 4 | Magisk Manager 首页识别 | ✅ | Manager `uid 10232` 以真实 UID 探针：`stat` 四级路径全 ok、`connect socket` rc=0、`ping_reply n=4 first=2`；用户现场确认界面已显示**已安装**；`lsetxattr` 失败仅因 tmpfs 无 xattr，不影响通信 |
| 5 | 普通应用 Root 授权/撤销 | ✅ | `ALLOW(2)`：`./appsu 10233 "id"` → `uid=0(root) … (u:r:shell:s0)` `exit=0`；`REVOKE(1)`：`Permission denied` `exit=13`；`/cache/magisk.log`：`su: request rejected (10233)` |
| 6 | 逆序回滚 + 收据 | ✅ | 见第 4 节，全部写回并复核 |

---

## 2. 本 boot 关键常量与地址（跨 boot 不可复用）

```
text_base        = 0xffffffd2b1e80000
selinux_state    = text + 0x03d70e00 = 0xffffffd2b5bf0e00
  .policy 字段    = state + 0x58       = 0xffffffd2b5bf0e58
selinux_avc      = text + 0x03d6f5b8（.bss 静态对象；threshold@+0，slots@+8，active_nodes@+0x180c）
audit_initialized= text + 0x03d51540
scratch 页        = text + 0x0410a000 = 0xffffffd2b5f8a000（init_pg_end.._end，6 页，离线校验 0x6000 字节全 0）
真 policy 指针    = 0xffffff800aad5000（本 boot）/ 假 policy = 0xffffffd2b5f8a000
nprim            = 3365（policydb+0x68 / policy+0x70）
permissive_map   : maps @ policy+0x238，highbit @ policy+0x240（9×384=3456 bit 覆盖全部类型）
shell 侧 SID      = 1909（本 boot）
```

---

## 3. 写入账本（全部已回滚）

| # | 目标 | 原值 | 写入值 | 回滚 |
|---|---|---|---|---|
| 1 | `state.policy` @ 0xffffffd2b5bf0e58 | `0xffffff800aad5000` | `0xffffffd2b5f8a000` | ✅ 已写回 `0050ad0a80ffffff` |
| 2 | 假 policydb @ scratch 页 | 全 0（保留页） | sidtab + policydb 副本 + permissive 位图 | ✅ 无引用即失效 |
| 3 | `/debug_ramdisk` 挂载（5 层 tmpfs） | 只读根 fs 目录 | tmpfs ×5 | ✅ 全部卸载，`mountinfo` 计数 0 |
| 4 | `/debug_ramdisk/*` 文件 | 无 | magisk/magiskpolicy/su/resetprop/.magisk | ✅ 随卸载消失 |
| 5 | magiskd 进程 21690 | 无 | 运行 | ✅ `kill -9`，`pidof` 为空 |
| 6 | `/data/adb/magisk/*` | 旧 payload 二进制 | APK 原生二进制 + assets | 保留（Magisk 标准目录，可由 Manager「卸载」清除） |

回滚后复核：`enforce=1`、`mls=1`、`cache_threshold=512`、`service list=304`（framework 无损坏）、`pidof magiskd` 空、`/debug_ramdisk` 无挂载。

---

## 4. 回滚脚本（可直接重放）

```sh
S=0xffffffd2b5bf0e58
kill -9 $(pidof magiskd) 2>/dev/null; sleep 2
for i in 1 2 3 4 5 6 7 8; do umount /debug_ramdisk 2>/dev/null || break; done
for i in 1 2 3 4 5 6 7 8; do umount -l /debug_ramdisk 2>/dev/null || break; done
./krw_client write-cmp $S 00a0f8b5d2ffffff 0050ad0a80ffffff   # 假 -> 真
./krw_client read     $S 8                                     # 期望 0050ad0a80ffffff
cat /sys/fs/selinux/enforce; cat /sys/fs/selinux/mls; cat /sys/fs/selinux/avc/cache_threshold
service list 2>/dev/null | wc -l                               # 期望 304
```

---

## 5. 端到端复现顺序（本次实测有效）

1. `./gl305_candidate`（uid 2000 的 PTY 内）→ root shell + broker；记录 `text_base`。
2. `sid_probe --permissive <text_base> 0x410a000` → `PERM_REDIRECT … OK`（**不做** mls 修改、**不做** AVC 全量 flush）。
3. 立刻 `mount -t tmpfs -o mode=0755 tmpfs /debug_ramdisk`（**不要在 redirect 之前试挂载**，否则 AVC 缓存拒绝节点会使后续一直失败）。
4. 部署 `magisk`/`magiskpolicy` + `su`/`resetprop` 软链，`/debug_ramdisk/magisk --daemon`。
5. `magisk -v` = 31.1、`su -c id` = uid 0 → 打开 Manager（首次可弹「修复运行环境」，改用 APK 原生二进制后消失）。
6. 授权/撤销：`magisk --sqlite "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES (<uid>,2/1,0,1,1)"`；**等 8 秒**（SuInfo 3 秒缓存）再发起 su。
7. 回滚：第 4 节。

---

## 6. 实验结论（工程事实，含被证伪的路线）

1. `CONFIG_SECURITY_SELINUX_DEVELOP=n`：`sel_enforce_ops(+0x18)=0`，`get_selinux_enforcing` 为 `mov w0,#1;ret` → **无法改成 permissive via enforce**。
2. `load_policy` 不可用：138 个活跃域 + 全区间尝试均 `errno=13`。
3. AVC 节点授权只覆盖部分类：`fifo_file`/`dir`/`capability` 有效；`sock_file create`、`dir mounton` **不落缓存**，手工插节点亦无效 → 该路线无法支撑 magiskd。
4. **伪造 policydb 是唯一可落地路径**，三个必须遵守的条件：
   - 假结构放内核镜像 `.bss` 尾部保留页（`init_pg_end.._end`），否则页回收 → `symtab_search` UAF；
   - redirect 后**第一次尝试必须成功**，否则 AVC 缓存拒绝节点导致"看起来没生效"；
   - 假 `mls_enabled` **必须保持原值 1**，置 0 会在数分钟内杀死 framework（实测 305→0 services）。
5. broker 脆弱：单次 chain 约可承受 ~1000 次请求；`--avcflush`（512×3 次 IO）会把它打死。permissive 生效后不再需要 kRW。
6. `/debug_ramdisk` 多次挂载会形成**叠加层**，新层会遮住 daemon 的 `.magisk/device` → `su` 报 Broken pipe；必须保证单层或始终操作最顶层。
7. Manager「需要修复运行环境」= `/data/adb/magisk` 二进制与 APK 自带 `libmagisk.so` 哈希不一致；从已安装 APK 解出覆盖后
   `MD5(APK libmagisk.so) = MD5(/data/adb/magisk/magisk) = MD5(/debug_ramdisk/magisk) = 3cc535dcd2d49465ec02c7c6426d6292`。
8. Magisk 侧约束：`magiskpolicy --live` 必须跳过（与假 policydb 冲突）；`zygisk` 必须为 0；`lsetxattr … EOPNOTSUPP` 属 tmpfs 无 xattr，不阻断功能。

---

## 7. 终态

- 内核侧：`state.policy` 已还原、AVC/threshold 未改、enforcing 始终为 1；假 policydb 页面无引用。
- 进程/挂载：magiskd 已停、`/debug_ramdisk` 无挂载。
- framework：`service list` 304 项，全程未重启。
- 遗留文件：`/data/adb/magisk/*`（APK 原生二进制）与 `/data/local/tmp/gl305-a7b19f0a-r1/*`（工具与日志）。
