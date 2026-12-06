# GhostRootToolbox.ps1 — TAS-AL00 临时 Root 图形工具箱（小白向）
#
# 双击「工具箱.bat」即可打开；所有步骤都有中文提示，失败会告诉你下一步该做什么。
# 设计原则：只改内存，不写任何分区；每一步都可逆；任何一步失败立即停止并给出原因。
#
# 关键设计：提权链必须在交互式 PTY 里跑（链靠 TTY 选目标进程），因此用 Tas305AdbKeeper
# 起一个持久 PTY，链跑完后在同一个 shell 里继续做 permissive + Magisk 部署。
# 如果 PTY 在链后被回收，收据里会显示 uid=2000，此时提示用户重启后重试。

[CmdletBinding()]
param([switch]$NoGui, [string]$Action = 'status')

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$Root = Split-Path -Parent $PSCommandPath
$PayloadDir = Join-Path $Root 'payload'
$SessionDir = Join-Path $Root 'logs'
$Remote = '/data/local/tmp/gl305'
$Serial = '<DEVICE_SERIAL>'
New-Item -ItemType Directory -Force -Path $SessionDir | Out-Null
$LogFile = Join-Path $SessionDir ('toolbox-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')

function Find-Adb {
    $candidates = @(
        (Join-Path $Root 'payload\platform-tools\adb.exe'),
        (Join-Path $Root 'platform-tools\adb.exe')
    )
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { return $c } }
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw '找不到 adb.exe：请确认工具箱目录里的 payload\platform-tools\adb.exe 存在。'
}
$Adb = Find-Adb
. ([scriptblock]::Create((Get-Content -LiteralPath (Join-Path $PayloadDir 'ks_logged.inc.ps1') -Raw)))
$script:LogBox = $null

function Say([string]$text) {
    $stamp = Get-Date -Format 'HH:mm:ss'
    $line = '[' + $stamp + '] ' + $text
    if ($script:LogBox) {
        $script:LogBox.AppendText($line + "`r`n")
        $script:LogBox.SelectionStart = $script:LogBox.TextLength
        $script:LogBox.ScrollToCaret()
        [System.Windows.Forms.Application]::DoEvents()
    } else {
        Write-Host $line
    }
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}

function Fail([string]$text) {
    Say ('操作失败：' + $text)
    throw $text
}

function Invoke-Adb([string[]]$argv, [int]$timeoutSec = 300) {
    $out = & $Adb -s $Serial @argv 2>&1
    return ($out | Out-String).Trim()
}
function Wait-Device([int]$seconds = 120) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $list = (& $Adb devices 2>&1 | Out-String)
        if ($list -match "$Serial\s+device") { return $true }
        if ($list -match "$Serial\s+unauthorized") {
            Say '设备已连接但未授权：请在手机屏幕上点「允许」并勾选「一律允许」。'
        }
        if ($list -match "$Serial\s+offline") {
            Say '设备处于 offline：请拔插一次数据线，或在手机上确认 USB 调试。'
        }
        Start-Sleep -Seconds 2
        [System.Windows.Forms.Application]::DoEvents()
    }
    return $false
}

function Get-BootId { return (Invoke-Adb @('shell', 'cat /proc/sys/kernel/random/boot_id') 30) }
function Get-PidOf([string]$name) { return (Invoke-Adb @('shell', "pidof $name") 30) }

function Step-Check {
    Say '=== 检查设备 ==='
    if (-not (Wait-Device 20)) { Fail '没有检测到手机。请用数据线连接、开启「USB 调试」，并在手机上点「允许」。' }
    $boot = Get-BootId
    $model = Invoke-Adb @('shell', 'getprop ro.product.model') 30
    $sdk = Invoke-Adb @('shell', 'getprop ro.build.version.sdk') 30
    $locked = Invoke-Adb @('shell', 'getprop ro.boot.flash.locked') 30
    $enforce = Invoke-Adb @('shell', 'cat /sys/fs/selinux/enforce') 30
    Say ('型号=' + $model + '  Android=' + $sdk + '  boot=' + $boot)
    Say ('bootloader锁=' + $locked + '  SELinux=' + $enforce)
    Say '设备可用'
    return @{ boot = $boot; model = $model }
}

function Push-Text([string]$localPath, [string]$remotePath) {
    $text = ((Get-Content -LiteralPath $localPath -Raw) -replace "`r`n", "`n")
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
    Invoke-Adb @('shell', "echo $b64 | base64 -d > $remotePath; chmod 0755 $remotePath") 60 | Out-Null
}

function Start-Keeper([string]$boot) {
    $keeper = Join-Path $PayloadDir 'Tas305AdbKeeper.exe'
    if (-not (Test-Path -LiteralPath $keeper)) { Fail ('缺少 ' + $keeper) }
    $pipe = 'tas305_gui_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $log = Join-Path $SessionDir ('keeper-' + $boot + '.log')
    $state = Join-Path $SessionDir ('keeper-' + $boot + '.state')
    Start-Process -FilePath $keeper -ArgumentList @(
        'serve', '--adb', $Adb, '--serial', $Serial, '--pipe', $pipe, '--log', $log, '--state', $state
    ) -WindowStyle Hidden
    Start-Sleep -Seconds 5
    return @{ pipe = $pipe; log = $log }
}
function Step-Root {
    Say '=== 一键 Root（内存态，重启即消失）==='
    $info = Step-Check
    Say '1/5 上传组件…'
    Invoke-Adb @('shell', "mkdir -p $Remote; chmod 0777 $Remote") 30 | Out-Null
    foreach ($name in @('gl_candidate', 'krw_client', 'sid_probe', 'mountprobe')) {
        $src = Join-Path $PayloadDir $name
        if (-not (Test-Path -LiteralPath $src)) { Fail ('缺少组件 ' + $name) }
        & $Adb -s $Serial push $src "$Remote/$name" | Out-Null
        Invoke-Adb @('shell', "chmod 0755 $Remote/$name") 30 | Out-Null
    }
    $mb = Join-Path $PayloadDir 'magiskbin'
    if (-not (Test-Path -LiteralPath $mb)) { Fail '缺少 payload\magiskbin（Magisk 二进制）' }
    Invoke-Adb @('shell', "mkdir -p $Remote/magiskbin; chmod 0777 $Remote/magiskbin") 30 | Out-Null
    foreach ($mf in Get-ChildItem -LiteralPath $mb -File) {
        & $Adb -s $Serial push $mf.FullName "$Remote/magiskbin/$($mf.Name)" | Out-Null
    }
    Invoke-Adb @('shell', "chmod 0755 $Remote/magiskbin/*") 30 | Out-Null
    Push-Text (Join-Path $PayloadDir 'glboot.sh') "$Remote/glboot.sh"
    Push-Text (Join-Path $PayloadDir 'glroot.sh') "$Remote/glroot.sh"

    Say '2/5 启动提权链（需要交互式 PTY，约 1–3 分钟，别拔线）…'
    $textBase = $null
    $k = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Say ('   第 ' + $attempt + ' 次尝试（新开一个 PTY）…')
        $k = Start-Keeper $info.boot
        $null = Invoke-KeeperRun -Command "cd $Remote && ./gl_candidate > chain.log 2>&1; echo CHAIN_DONE" `
            -PipeName $k.pipe -LogPath $k.log -WaitMs 240000
        $devCmd = ('cd {0}; TB=`grep -o "text=0x[0-9a-fA-F]*" chain.log | head -1 | cut -d= -f2`; echo TB=$TB; grep -a "phase=arm" chain.log | tail -1' -f $Remote)
        $probe = Invoke-Adb @('shell', $devCmd) 30
        if ($probe) { Say ('   ' + ($probe -replace "`n", ' | ')) }
        if ($probe -match 'TB=(0x[0-9a-fA-F]+)') { $textBase = $Matches[1] }
        if ($probe -match 'phase=arm ok=1' -and $textBase) { break }
        Say '   本次未通过（详见设备上的 /data/local/tmp/gl305/chain.log）'
    }
    if (-not $textBase) {
        $load = Invoke-Adb @('shell', 'cat /proc/loadavg') 20
        Fail ('提权链没成功。当前 load=' + $load + '。若第一个数字大于 20，请重启手机后重试（每次开机大约只有 2 次机会）。')
    }
    Say ('   text_base = ' + $textBase)

    Say '3/5 关闭 SELinux 拦截 + tmpfs + Magisk…'
    $bootOut = Invoke-KeeperRun -Command "sh $Remote/glboot.sh $textBase" -PipeName $k.pipe -LogPath $k.log -WaitMs 220000
    Say (($bootOut | Out-String).Trim())
    $receipt = Invoke-Adb @('shell', "cat $Remote/glboot_receipt.txt") 30
    Say $receipt
    if ($receipt -notmatch 'GLBOOT_OK') {
        if ($receipt -match 'uid=2000') {
            Fail '提权的交互式 shell 已被回收（收据里 uid=2000）。请重启手机后重新点「② 一键 Root」。'
        }
        Fail '安装 Magisk 失败，收据见上。'
    }
    Say '4/5 校验…'
    Step-Status
    Say '5/5 完成：可以点「③ 装 Magisk 管理器」或「④ 装 MT 并授权」。'
}
function Step-Status {
    $boot = Get-BootId
    $magiskd = Get-PidOf 'magiskd'
    $ver = Invoke-Adb @('shell', '/debug_ramdisk/magisk -v 2>/dev/null') 30
    $su = Invoke-Adb @('shell', '/debug_ramdisk/su -c id 2>/dev/null') 30
    $svc = Invoke-Adb @('shell', 'service list 2>/dev/null | wc -l') 30
    Say '=== 当前状态 ==='
    Say ('boot=' + $boot)
    if ($magiskd) { Say ('magiskd=' + $magiskd) } else { Say 'magiskd=未运行' }
    if ($ver) { Say ('magisk=' + $ver) } else { Say 'magisk=未安装' }
    if ($su) { Say ('su=' + ($su -split "`n")[0]) } else { Say 'su=不可用' }
    Say ('系统服务数=' + $svc + '（正常约 300；若为 0 说明系统异常，请重启）')
}

function Step-InstallManager {
    $apk = Join-Path $PayloadDir 'Magisk-v31.1.apk'
    if (-not (Test-Path -LiteralPath $apk)) { Fail ('缺少 ' + $apk) }
    Say '=== 安装 Magisk 管理器 ==='
    & $Adb -s $Serial push $apk "$Remote/magisk.apk" | Out-Null
    $r = Invoke-Adb @('shell', "pm install -r $Remote/magisk.apk") 180
    Say $r
    if ($r -notmatch 'Success') { Fail '安装失败：请解锁手机屏幕后重试（安装确认框需要点一下）。' }
    Invoke-Adb @('shell', 'monkey -p com.topjohnwu.magisk -c android.intent.category.LAUNCHER 1') 60 | Out-Null
    Say '已安装并打开管理器'
}

function Step-InstallMT {
    $apk = Join-Path $PayloadDir 'MT.apk'
    if (-not (Test-Path -LiteralPath $apk)) { Fail '缺少 payload\MT.apk（把 MT 管理器 apk 改名为 MT.apk 放进去）' }
    Say '=== 安装 MT 管理器并授权 root ==='
    & $Adb -s $Serial push $apk "$Remote/mt.apk" | Out-Null
    $r = Invoke-Adb @('shell', "pm install -r $Remote/mt.apk") 240
    Say $r
    if ($r -notmatch 'Success') { Fail '安装失败：请解锁屏幕后重试（确认框要点「继续安装」）。' }
    $uidLine = Invoke-Adb @('shell', "pm list packages -U 2>/dev/null | grep bin.mt.plus") 60
    if (-not $uidLine) { Fail '没有查到 MT 的 uid，安装可能未生效。' }
    $uid = ($uidLine -split 'uid:')[1].Trim()
    Say ('MT uid = ' + $uid)
    Push-Text (Join-Path $PayloadDir 'grant.sh') "$Remote/grant.sh"
    Say ((Invoke-Adb @('shell', "/debug_ramdisk/su -c 'sh $Remote/grant.sh $uid 2'") 60))
    Say '   已写入授权（Magisk 有约 3 秒缓存，等一下生效）'
    Start-Sleep -Seconds 4
    $check = Invoke-Adb @('shell', '/debug_ramdisk/su -c id') 60
    if ($check) { Say ('su 自检=' + ($check -split "`n")[0]) } else { Say 'su 自检=不可用（请先做「② 一键 Root」）' }
    Say 'MT 已授权：打开 MT → 侧栏「终端」→ 输入 su，看到 uid=0 即成功'
}

function Step-Rollback {
    Say '=== 回滚 ==='
    $hasRoot = Get-PidOf 'magiskd'
    if ($hasRoot) {
        Invoke-Adb @('shell', "/debug_ramdisk/su -c 'kill -9 '$(pidof magiskd)") 60 | Out-Null
        Say '已请求停止 magiskd'
    } else {
        Say 'magiskd 未运行，无需停止'
    }
    Say ('enforce=' + (Invoke-Adb @('shell', 'cat /sys/fs/selinux/enforce') 30))
    Say '提示：SELinux 指针与临时挂载会随重启彻底清除，建议直接重启手机完成还原。'
}

function Step-SystemFix {
    Say '=== 系统修复 / 回退（调用本机 HiSuite）==='
    $boot = Get-BootId
    $model = Invoke-Adb @('shell', 'getprop ro.product.model') 30
    $rel = Invoke-Adb @('shell', 'getprop ro.build.version.release') 30
    $disp = Invoke-Adb @('shell', 'getprop ro.build.display.id') 30
    $inc = Invoke-Adb @('shell', 'getprop ro.build.version.incremental') 30
    $aosp = Invoke-Adb @('shell', 'getprop ro.media.aosp.version') 30
    $fp = @(
        'FIX_RECEIPT ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
        'model=' + $model, 'android=' + $rel, 'display_id=' + $disp,
        'incremental=' + $inc, 'aosp=' + $aosp, 'boot_id=' + $boot
    )
    $rcpt = Join-Path $SessionDir ('before-fix-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
    $fp | Set-Content -LiteralPath $rcpt -Encoding UTF8
    $fp | ForEach-Object { if ($_) { Say $_ } }
    Say ('版本指纹已存：' + $rcpt)
    $hs = 'C:\Program Files (x86)\HiSuite\HiSuite.exe'
    if (-not (Test-Path -LiteralPath $hs)) { Fail '没找到 HiSuite。请先安装「华为手机助手」再点这个按钮。' }
    Start-Process -FilePath $hs | Out-Null
    Say '已启动华为手机助手。接下来请在 HiSuite 里操作：'
    Say '  1) 手机解锁、电量 50% 以上、全程不要拔线；'
    Say '  2) HiSuite 首页点【系统更新】；'
    Say '  3) 想清干净系统就点【修复】（重刷当前版本，官方支持，风险最低）；'
    Say '  4) 想换版本才点【历史版本】——能不能回退由华为服务器和手机端策略决定，不是本工具能强推的。'
    Say '修复/回退完成后，回到本工具箱点「① 检查设备」再点「② 一键 Root」即可。'
    $oldDisp = $disp; $oldInc = $inc; $oldBoot = $boot
    Say '正在等待手机完成修复/回退（最长 20 分钟）…'
    $deadline = (Get-Date).AddMinutes(20)
    $lastNote = Get-Date
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        [System.Windows.Forms.Application]::DoEvents()
        $dev = (& $Adb devices 2>&1 | Out-String)
        if ($dev -notmatch "$Serial\s+device") {
            if (((Get-Date) - $lastNote).TotalSeconds -ge 30) { Say '   手机正在重启/升级中（暂时看不到设备），继续等待…'; $lastNote = Get-Date }
            continue
        }
        $nb = Invoke-Adb @('shell', 'cat /proc/sys/kernel/random/boot_id') 20
        $nd = Invoke-Adb @('shell', 'getprop ro.build.display.id') 20
        $ni = Invoke-Adb @('shell', 'getprop ro.build.version.incremental') 20
        if ($nd -ne $oldDisp -or $ni -ne $oldInc) {
            Say ('版本已变化：' + $oldDisp + ' → ' + $nd)
            Say '请点「② 一键 Root」重新获取临时 root，再点「③ / ④」重装管理器并重新授权。'
            return
        }
        if ($nb -ne $oldBoot) {
            Say '检测到手机已重启：同版本修复完成。请点「② 一键 Root」。'
            return
        }
        if (((Get-Date) - $lastNote).TotalSeconds -ge 60) { Say '   仍在等待 HiSuite 完成…'; $lastNote = Get-Date }
    }
    Say '等待超时：请回到 HiSuite 查看进度；完成后点「② 一键 Root」。'
}
function Step-LocalRepair {
    Say '=== 同版本本地修复（dload 方式，等价于华为"系统修复"）==='
    $info = Step-Check
    $disp = Invoke-Adb @('shell', 'getprop ro.build.display.id') 30
    Say ('本机当前版本：' + $disp)
    $fw = Join-Path $PayloadDir 'firmware\update.zip'
    if (-not (Test-Path -LiteralPath $fw)) {
        Say ('没有找到固件包：' + $fw)
        Say '把与本机【完全同版本】的官方 update.zip 放到 payload\firmware\ 并改名 update.zip，再点一次。'
        Say '（跨版本包会被 eRecovery 拒绝；同版本包就是官方"系统修复"用的那种。）'
        return
    }
    Say '1/4 建立 /sdcard/dload …'
    Invoke-Adb @('shell', 'mkdir -p /sdcard/dload; rm -f /sdcard/dload/update.zip') 30 | Out-Null
    Say '2/4 推送固件包（几个 GB 会慢，别拔线）…'
    & $Adb -s $Serial push $fw '/sdcard/dload/update.zip' | Out-Null
    Say ('3/4 校验：' + (Invoke-Adb @('shell', 'ls -l /sdcard/dload/update.zip') 30))
    Say '4/4 进入 eRecovery 刷入同版本：'
    Say '   ① 关机（长按电源 10 秒）'
    Say '   ② 同时按住【音量+】+【电源】直到出现 Huawei 标志，松手进入 eRecovery'
    Say '   ③ 选【从存储卡升级】→ dload/update.zip → 确认'
    Say '   ④ 完成后自动重启；回来点「① 检查设备」确认版本没变，再点「② 一键 Root」'
    Say '提示：这条路径不改 bootloader、不清数据，是官方支持的"同版本修复"。'
}
function Open-Log { Start-Process notepad.exe -ArgumentList $LogFile }

if ($NoGui) {
    switch ($Action) {
        'check'    { Step-Check | Out-Null }
        'root'     { Step-Root }
        'status'   { Step-Status }
        'manager'  { Step-InstallManager }
        'mt'       { Step-InstallMT }
        'rollback' { Step-Rollback }
        'sysfix'   { Step-SystemFix }
        'localrepair' { Step-LocalRepair }
        'log'      { Open-Log }
        default    { Step-Status }
    }
    return
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'TAS-AL00 临时 Root 工具箱  v1.0'
$form.Size = New-Object Drawing.Size(880, 640)
$form.StartPosition = 'CenterScreen'
$form.BackColor = [Drawing.Color]::FromArgb(28, 30, 34)
$form.ForeColor = [Drawing.Color]::White
$form.Font = New-Object Drawing.Font('Microsoft YaHei UI', 10)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'GhostLock 临时 Root 工具箱'
$title.Font = New-Object Drawing.Font('Microsoft YaHei UI', 16, [Drawing.FontStyle]::Bold)
$title.Location = New-Object Drawing.Point(20, 12)
$title.Size = New-Object Drawing.Size(700, 36)
$form.Controls.Add($title)

$sub = New-Object System.Windows.Forms.Label
$sub.Text = '只改内存，不写分区；重启即恢复。按顺序点按钮即可。'
$sub.ForeColor = [Drawing.Color]::FromArgb(160, 200, 255)
$sub.Location = New-Object Drawing.Point(22, 48)
$sub.Size = New-Object Drawing.Size(760, 24)
$form.Controls.Add($sub)

$btnPanel = New-Object System.Windows.Forms.FlowLayoutPanel
$btnPanel.Location = New-Object Drawing.Point(20, 82)
$btnPanel.Size = New-Object Drawing.Size(830, 110)
$form.Controls.Add($btnPanel)

$script:buttons = @()
function New-ToolButton([string]$text, [scriptblock]$onClick) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Size = New-Object Drawing.Size(190, 44)
    $b.FlatStyle = 'Flat'
    $b.BackColor = [Drawing.Color]::FromArgb(58, 96, 168)
    $b.ForeColor = [Drawing.Color]::White
    $b.Font = New-Object Drawing.Font('Microsoft YaHei UI', 10, [Drawing.FontStyle]::Bold)
    $b.Add_Click({
        $script:buttons | ForEach-Object { $_.Enabled = $false }
        try { & $onClick } catch { Say ('操作失败：' + $_.Exception.Message) }
        finally { $script:buttons | ForEach-Object { $_.Enabled = $true } }
    }.GetNewClosure())
    $btnPanel.Controls.Add($b)
    $script:buttons += $b
}

New-ToolButton '① 检查设备' { Step-Check | Out-Null }
New-ToolButton '② 一键 Root' { Step-Root }
New-ToolButton '③ 装 Magisk 管理器' { Step-InstallManager }
New-ToolButton '④ 装 MT 并授权' { Step-InstallMT }
New-ToolButton '⑤ 查看状态' { Step-Status }
New-ToolButton '⑥ 回滚还原' { Step-Rollback }
New-ToolButton '⑧ 系统修复(HiSuite)' { Step-SystemFix }
New-ToolButton '⑨ 同版本本地修复' { Step-LocalRepair }
New-ToolButton '⑦ 打开日志' { Open-Log }

$script:LogBox = New-Object System.Windows.Forms.TextBox
$script:LogBox.Multiline = $true
$script:LogBox.ScrollBars = 'Vertical'
$script:LogBox.ReadOnly = $true
$script:LogBox.BackColor = [Drawing.Color]::FromArgb(16, 18, 22)
$script:LogBox.ForeColor = [Drawing.Color]::FromArgb(220, 230, 240)
$script:LogBox.Font = New-Object Drawing.Font('Consolas', 9)
$script:LogBox.Location = New-Object Drawing.Point(20, 208)
$script:LogBox.Size = New-Object Drawing.Size(830, 380)
$form.Controls.Add($script:LogBox)

Say ('工具箱已就绪  日志：' + $LogFile)
Say '第一步：点「① 检查设备」。若提示未授权，请在手机上点「允许」。'

[void]$form.ShowDialog()
