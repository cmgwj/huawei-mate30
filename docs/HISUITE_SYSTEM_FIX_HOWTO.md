# 华为手机助手「系统修复 / 降级」过程还原（本地 HiSuite 14.0.0.370）

> 目标机型：TAS-AL00，Android 12 / HarmonyOS 4.x，`ro.boot.flash.locked=1`
> 目标：还原到**本机当前版本**（同版本重刷）作为临时 root 前的干净基线
> 方法：对本地 HiSuite 做静态字符串/配置提取（不联网、不改 HiSuite 文件、不对该服务发起任何探测）

## 1. 本地安装与版本

```
C:\Program Files (x86)\HiSuite
HiSuite.exe              11.0 MB
CommBase.dll              2.8 MB   ← HDB 消息定义
FirmwareUpdate.dll        3.3 MB
hdbtransport.exe         14.6 MB   ← HDB（华为调试桥）传输层
hwtransport.exe          15.2 MB
RunInfo.ini              version=14.0.0.370
```

## 2. 服务端点（`UrlInfo.ini`）

```
update     = https://query.hicloud.com      ← 版本/回退查询
bl_update  = https://query.hicloud.com      ← bootloader 版本校验
bi_report  = https://data.hicloud.com
consumer_download = https://consumer-tkbdownload.huawei.com
```
即：HiSuite 先向 `query.hicloud.com` 查询「本机型 + 本 IMEI + 当前版本」可用的版本清单与包地址，
再由 PC 下载固件包，最后投递给手机。**回退是否可选由服务器返回的清单决定。**

## 3. HDB 消息（`CommBase.dll` / `HiSuite.exe` 字符串区）

### 3.1 系统更新 / 回退
```
OTAUpdateRequest   message_type = 451
    update_type            // 更新类型
    data_path              // PC 侧固件包路径（投递给手机用）
    ab_system              // A/B 槽
    is_rollback_update     // ★ 回退开关：true=降级，缺省=同版本修复
    is_switch_hmos_update  // ★ Android ↔ HarmonyOS 跨系统开关
OTAUpdateResponse  message_type = 452
    state                  // 手机侧执行状态
```

### 3.2 安装类（APK/包安装，供对照）
```
file_path, sha256_checksum, replace_existing, is_sdcard, allow_downgrade, silence
InstallApkReport → message_type = 35, sha256_checksum, result
```

### 3.3 AT 通道（部分机型/模块走这里，`cmddict.ini`）
```
AT^HOTAUPGRADE <update_file_path>
  ^HOTAUPGRADE: … OK
response_params: soft_version / android_version / app_version_name / app_version_code
```
即除 HDB 外还存在一条「把本地包路径交给升级引擎」的 AT 指令通道。

## 4. 手机侧校验项（`HiSuite.exe` 字符串）

```
blVersionInfo / blVersionCheckResults   // bootloader 版本与允许范围
keyAttestation                          // 密钥证明（包签名/设备身份）
deviceCertificate                       // 设备证书
restrictedRecovery                      // 恢复限制开关
versionPackageType / packageIndex       // 包类型与序号
reserveUrl                              // 备用下载地址
recovery / rollback / notify_custom_001.xml
```
结论：**投递只是第一步**，真正的"能不能装/能不能降"由手机端这几项判定；
同版本包（不带 `is_rollback_update`）在这些校验下必然通过。

## 5. UI 结构（`skin\hisuite\*.xml`，用于自动化点击）

| 文件 | 命中标签 |
|---|---|
| `home.xml` | 修复, 系统更新 |
| `systemupdate.xml` | 升级, **回退**, 版本, 系统更新 |
| `repair.xml` | 修复 |
| `hisuiteupdatebox.xml` / `messagebox.xml` | 升级, 版本 |

## 6. 由还原结果得出的三条可执行路径

| 路径 | 做法 | 是否需要服务器 | 风险 | 工具箱按钮 |
|---|---|---|---|---|
| **A 同版本修复（HiSuite）** | 启动 HiSuite，人点「系统更新 → 修复」；工具箱记录版本指纹并盯更新 | 需要（走 query.hicloud.com） | 最低（官方路径） | **⑧ 系统修复(HiSuite)** |
| **B 同版本本地修复（dload）** | 把同版本 `update.zip` 推到 `/sdcard/dload/`，进 eRecovery「从存储卡升级」 | 不需要 | 低（同版本包） | **⑨ 同版本本地修复** |
| **C 自定义 HDB 投递** | 自己实现 HDB 会话，发 msg 451 带 `data_path`（可设 `is_rollback_update`） | 不需要（但要自备签名包） | 高：HDB 私有协议 + 手机端 `keyAttestation/blVersionInfo` 校验 | 未做（工程量大，且锁 BL 机型跨版本会被拒） |

**本次采用 A + B**：都能实现"还原到本机版本"，且都不需要破解华为的签名与协议。

## 7. 与临时 root 的衔接

1. 修复/回退完成 → 手机版本指纹与修复前一致（工具箱会对比 `display_id` / `incremental`）；
2. 因为 build 没变，工具箱里的地址常量（`selinux_state+0x3d70e00`、`selinux_avc+0x3d6f5b8`、
   `scratch = text+0x410a000`）**仍然适用**，不需要重新做符号表；
3. 直接点「② 一键 Root」即可重新拿到 live Magisk；
4. 注意：`/data/adb/magisk.db` 的授权记录会被清空 → 需要用「④ 装 MT 并授权」重新授权一次。
