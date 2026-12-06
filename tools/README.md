# TAS-AL00 临时 Root 工具箱（小白版）

> 只改内存，**不写任何分区**（不刷 boot、不动 vbmeta）。手机重启后自动恢复原样，可以反复使用。
> 适用：TAS-AL00（HarmonyOS / Android 12 / 内核 5.10.43 / 已锁 bootloader）。

## 一、准备工作（只做一次）

1. 手机上打开：**设置 → 关于手机**，连点「版本号」7 次 → 出现「开发者选项」。
2. 进入 **设置 → 系统和更新 → 开发人员选项**，打开 **「USB 调试」**。
3. 用数据线把手机连到电脑，手机弹出「是否允许 USB 调试」→ 勾选「一律允许」→ 点**允许**。
4. 电脑上需要能识别手机（第一次插会装驱动，等它装完）。

## 二、使用（每次开机后做一次）

双击 **`工具箱.bat`**，按顺序点：

| 步骤 | 按钮 | 说明 |
|---|---|---|
| 1 | **① 检查设备** | 显示型号、Android 版本、boot id。失败会提示是没插线、没开 USB 调试、还是没点「允许」 |
| 2 | **② 一键 Root** | 约 1–3 分钟。自动完成：提权 → 关闭 SELinux 拦截 → 建立临时目录 → 启动 Magisk。**期间不要拔线** |
| 3 | **③ 装 Magisk 管理器** | 装上并打开 Magisk（首次打开如需「修复运行环境」，点一次让它自己修） |
| 4 | **④ 装 MT 并授权** | 装 MT 管理器并把它的 UID 写进 Magisk 授权表，打开 MT → 侧栏「终端」→ 输入 `su` 就能看到 `uid=0` |
| 5 | **⑤ 查看状态** | 随时确认 magiskd / magisk 版本 / su 是否正常 |
| 6 | **⑥ 回滚还原** | 停止 root。彻底恢复请直接重启手机（内存改动全部消失） |

**⑦ 打开日志**：出问题时把日志文件发给对方即可定位。

## 三、常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 提示「设备未授权」 | 手机没点允许 | 看手机屏幕，勾「一律允许」再点允许 |
| 提示「没有检测到手机」 | 线松 / 只充电模式 / 没开 USB 调试 | 换线、下拉通知栏把 USB 模式改为「传输文件」、确认 USB 调试开着 |
| 一键 Root 两次都失败 | 该漏洞本身成功率约 1/2 | 拔插数据线重试；仍失败就重启手机，再点一次 |
| 装 Magisk 管理器失败 | 手机锁屏，安装确认框没人点 | 解锁屏幕，再点一次 |
| Magisk 里显示「需要修复运行环境」 | 手机里的 Magisk 二进制与 App 不同源 | 点 Magisk 里的「修复运行环境」，或重新点 ② 一键 Root |
| 装完 MT 打开还是没 root | 授权有约 3 秒缓存 | 杀掉 MT 重新打开；仍不行点 ⑤ 看状态 |

## 四、目录说明

```
工具箱.bat                 双击启动
GhostRootToolbox.ps1       主程序（图形界面 + 全部逻辑）
payload\                   运行所需组件（不要删）
  gl_candidate             提权链（本机型冻结版）
  krw_client / sid_probe / mountprobe    内核读写与 SELinux 工具
  glboot.sh / glroot.sh    设备端一键脚本
  Tas305AdbKeeper.exe      交互式 shell 保持器
  Magisk-v31.1.apk         Magisk 管理器
  MT.apk                   MT 管理器
  platform-tools\          adb
logs\                      每次运行的日志
```

## 五、原理一句话版

用 CVE-2026-43499 在内存里伪造 `file_operations` 拿到页级读写 → 把 SELinux 的策略指针指向一份「全部放行」的副本（`getenforce` 仍显示 Enforcing）→ 把 Magisk 装进 `/debug_ramdisk` 的 tmpfs 并启动 `magiskd` → 之后所有 App 通过 Magisk 的 `su` 拿 root。
**全部是内存改动，重启即恢复；不写任何分区，不会变砖。**

## 六、系统修复 / 回退（新增）

临时 root 反复实验后，手机里会留下 `/data/adb` 旧二进制和 Magisk 旧配置，导致管理器提示「需要修复运行环境」。工具箱提供两条"回到本机版本"的路：

| 按钮 | 做什么 | 需要什么 |
|---|---|---|
| **⑧ 系统修复(HiSuite)** | 记录当前版本指纹 → 启动电脑上的华为手机助手 → 盯着手机等结果（版本变了/只是重启了都能识别） | 电脑装了 HiSuite、能联网 |
| **⑨ 同版本本地修复** | 把 `payload\firmware\update.zip` 推到 `/sdcard/dload/`，然后引导你进 eRecovery 刷入 | 需要与本机**完全同版本**的官方 `update.zip`（放到 `payload\firmware\`） |

两条路都不改 bootloader、不动分区表；同版本刷完 `display_id` 不变，工具箱的偏移常量仍然适用，直接点「② 一键 Root」即可。

> 逆向结论（详见 `analysis/HISUITE_SYSTEM_FIX_HOWTO.md`）：HiSuite 的"修复/回退"是
> `query.hicloud.com` 查版本清单 → PC 下载 → HDB `OTAUpdateRequest(msg 451, is_rollback_update)` 投递；
> 能否降级由手机端 `blVersionInfo / keyAttestation / deviceCertificate` 判定。
> 所以工具箱**不自己造 HDB 协议**，只调 HiSuite 或走 eRecovery 的官方 dload 通道。

## 七、桌面版界面（ToolboxDesktop）

双击 **设备工具箱.bat**（或桌面快捷方式「打开设备工具箱」）打开的是 WPF 桌面版：

- 左侧导航：**设备概览 / 运行日志 / 系统维护 / 临时 Root**
- 「临时 Root」页把 WinForms 版的能力全搬过来了：① 检查设备 ② 一键 Root ③ 装 Magisk 管理器
  ④ 装 MT 并授权 ⑤ 查看状态 ⑥ 回滚 ⑧ 系统修复(HiSuite) ⑨ 同版本本地修复 + 输出窗口
- 所有动作在后台 Runspace 跑，界面不卡；输出实时刷到页内黑框
- 想在命令行里批量跑：`powershell -STA -File ToolboxDesktop.ps1 -CaptureTo 预览.png -CapturePage RootPage`
  （只渲染界面到 PNG，用于截图/自检，不弹窗）

代码分工：
```
ToolboxDesktop.xaml       界面布局
ToolboxDesktop.Data.ps1   设备信息/日志/HiSuite 检测
ToolboxDesktop.Root.ps1   Root 页与后台任务接线
GhostRootLib.ps1          Root 全部动作（无 UI 的核心库）
ToolboxDesktop.ps1        主入口（加载 XAML + dot-source 上面两个）
```