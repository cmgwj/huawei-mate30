# GhostRootLib.ps1 — toolbox core (no UI).
#
# 被两个界面共用：
#   GhostRootToolbox.ps1   (WinForms 版)
#   ToolboxDesktop.ps1     (WPF 桌面版，通过 ToolboxDesktop.Root.ps1 接入)
#
# 用法：
#   . .\GhostRootLib.ps1
#   Initialize-GhostRoot -PayloadDir <dir> -SessionDir <dir> -Say { param($t) ... }
#   Step-Check / Step-Root / Step-Status / Step-InstallManager / Step-InstallMT
#   Step-Rollback / Step-SystemFix / Step-LocalRepair
#
# 原则：只改内存，不写分区；任何一步失败立即停止并通过 Fail 抛出。

$script:GlCtx = @{
    Adb = $null; Serial = '<DEVICE_SERIAL>'; Remote = '/data/local/tmp/gl305'
    PayloadDir = ''; SessionDir = ''; Say = $null; LogFile = $null; Busy = $false
}

function Initialize-GhostRoot {
    param(
        [Parameter(Mandatory = $true)][string]$PayloadDir,
        [Parameter(Mandatory = $true)][string]$SessionDir,
        [scriptblock]$Say,
        [string]$Adb,
        [string]$Serial = '<DEVICE_SERIAL>'
    )
    $script:GlCtx.PayloadDir = $PayloadDir
    $script:GlCtx.SessionDir = $SessionDir
    $script:GlCtx.Serial = $Serial
    $script:GlCtx.Say = $Say
    New-Item -ItemType Directory -Force -Path $SessionDir | Out-Null
    $script:GlCtx.LogFile = Join-Path $SessionDir ('root-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    if ($Adb) { $script:GlCtx.Adb = $Adb }
    if (-not $script:GlCtx.Adb) {
        foreach ($c in @((Join-Path $PayloadDir 'platform-tools\adb.exe'),
                         (Join-Path (Split-Path -Parent $PayloadDir) 'platform-tools\adb.exe'))) {
            if (Test-Path -LiteralPath $c) { $script:GlCtx.Adb = $c; break }
        }
    }
    if (-not $script:GlCtx.Adb) {
        $cmd = Get-Command adb -ErrorAction SilentlyContinue
        if ($cmd) { $script:GlCtx.Adb = $cmd.Source } else { throw '找不到 adb.exe' }
    }
    $helper = Join-Path $PayloadDir 'ks_logged.inc.ps1'
    if (Test-Path -LiteralPath $helper) {
        . ([scriptblock]::Create((Get-Content -LiteralPath $helper -Raw)))
    }
    return $script:GlCtx
}

function Say-Root([string]$text) {
    $stamp = Get-Date -Format 'HH:mm:ss'
    $line = '[' + $stamp + '] ' + $text
    if ($script:GlCtx.Say) { & $script:GlCtx.Say $line }
    if ($script:GlCtx.LogFile) { Add-Content -LiteralPath $script:GlCtx.LogFile -Value $line -Encoding UTF8 }
}

function Fail([string]$text) {
    Say-Root ('操作失败：' + $text)
    throw $text
}

function Invoke-Adb([string[]]$argv, [int]$timeoutSec = 300) {
    $out = & $script:GlCtx.Adb -s $script:GlCtx.Serial @argv 2>&1
    return ($out | Out-String).Trim()
}

function Wait-Device([int]$seconds = 120) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $list = (& $script:GlCtx.Adb devices 2>&1 | Out-String)
        if ($list -match "$($script:GlCtx.Serial)\s+device") { return $true }
        if ($list -match "$($script:GlCtx.Serial)\s+unauthorized") { Say-Root '设备已连接但未授权：请在手机上点「允许」。' }
        if ($list -match "$($script:GlCtx.Serial)\s+offline") { Say-Root '设备 offline：请拔插数据线。' }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Get-BootId { return (Invoke-Adb @('shell', 'cat /proc/sys/kernel/random/boot_id') 30) }
function Get-PidOf([string]$name) { return (Invoke-Adb @('shell', "pidof $name") 30) }

function Get-RootStatus {
    $s = @{ boot = ''; magiskd = ''; magisk = ''; su = ''; services = ''; load = '' }
    $s.boot = Invoke-Adb @('shell', 'cat /proc/sys/kernel/random/boot_id') 20
    $s.magiskd = Invoke-Adb @('shell', 'pidof magiskd') 20
    $s.magisk = Invoke-Adb @('shell', '/debug_ramdisk/magisk -v 2>/dev/null') 20
    $s.su = Invoke-Adb @('shell', '/debug_ramdisk/su -c id 2>/dev/null | head -1') 20
    $s.services = Invoke-Adb @('shell', 'service list 2>/dev/null | wc -l') 20
    $s.load = Invoke-Adb @('shell', 'cat /proc/loadavg') 20
    return $s
}

function Step-Check {
    Say-Root '=== 检查设备 ==='
    if (-not (Wait-Device 20)) { Fail '没有检测到手机：请插线、开「USB 调试」，并在手机上点「允许」。' }
    $boot = Get-BootId
    $model = Invoke-Adb @('shell', 'getprop ro.product.model') 30
    $sdk = Invoke-Adb @('shell', 'getprop ro.build.version.sdk') 30
    $disp = Invoke-Adb @('shell', 'getprop ro.build.display.id') 30
    $locked = Invoke-Adb @('shell', 'getprop ro.boot.flash.locked') 30
    $enforce = Invoke-Adb @('shell', 'cat /sys/fs/selinux/enforce') 30
    Say-Root ('型号=' + $model + '  Android=' + $sdk + '  boot=' + $boot)
    Say-Root ('版本=' + $disp + '  bootloader锁=' + $locked + '  SELinux=' + $enforce)
    Say-Root '设备可用'
    return @{ boot = $boot; model = $model; display = $disp }
}

function Push-Text([string]$localPath, [string]$remotePath) {
    $text = ((Get-Content -LiteralPath $localPath -Raw) -replace "`r`n", "`n")
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
    Invoke-Adb @('shell', "echo $b64 | base64 -d > $remotePath; chmod 0755 $remotePath") 60 | Out-Null
}

function Start-Keeper([string]$boot) {
    $keeper = Join-Path $script:GlCtx.PayloadDir 'Tas305AdbKeeper.exe'
    if (-not (Test-Path -LiteralPath $keeper)) { Fail ('缺少 ' + $keeper) }
    $pipe = 'tas305_gui_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $log = Join-Path $script:GlCtx.SessionDir ('keeper-' + $boot + '.log')
    $state = Join-Path $script:GlCtx.SessionDir ('keeper-' + $boot + '.state')
    Start-Process -FilePath $keeper -ArgumentList @(
        'serve', '--adb', $script:GlCtx.Adb, '--serial', $script:GlCtx.Serial,
        '--pipe', $pipe, '--log', $log, '--state', $state) -WindowStyle Hidden
    Start-Sleep -Seconds 5
    return @{ pipe = $pipe; log = $log }
}

function Step-Root {
    Say-Root '=== 一键 Root（内存态，重启即消失）==='
    $info = Step-Check
    Say-Root '1/5 上传组件…'
    $Remote = $script:GlCtx.Remote
    Invoke-Adb @('shell', "mkdir -p $Remote; chmod 0777 $Remote") 30 | Out-Null
    foreach ($name in @('gl_candidate', 'krw_client', 'sid_probe', 'mountprobe')) {
        $src = Join-Path $script:GlCtx.PayloadDir $name
        if (-not (Test-Path -LiteralPath $src)) { Fail ('缺少组件 ' + $name) }
        & $script:GlCtx.Adb -s $script:GlCtx.Serial push $src "$Remote/$name" | Out-Null
        Invoke-Adb @('shell', "chmod 0755 $Remote/$name") 30 | Out-Null
    }
    $mb = Join-Path $script:GlCtx.PayloadDir 'magiskbin'
    if (-not (Test-Path -LiteralPath $mb)) { Fail '缺少 payload\magiskbin' }
    Invoke-Adb @('shell', "mkdir -p $Remote/magiskbin; chmod 0777 $Remote/magiskbin") 30 | Out-Null
    foreach ($mf in Get-ChildItem -LiteralPath $mb -File) {
        & $script:GlCtx.Adb -s $script:GlCtx.Serial push $mf.FullName "$Remote/magiskbin/$($mf.Name)" | Out-Null
    }
    Invoke-Adb @('shell', "chmod 0755 $Remote/magiskbin/*") 30 | Out-Null
    Push-Text (Join-Path $script:GlCtx.PayloadDir 'glboot.sh') "$Remote/glboot.sh"
    Push-Text (Join-Path $script:GlCtx.PayloadDir 'glroot.sh') "$Remote/glroot.sh"

    Say-Root '2/5 启动提权链（需要交互式 PTY，1–3 分钟，别拔线）…'
    $textBase = $null
    $k = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Say-Root ('   第 ' + $attempt + ' 次尝试（新开一个 PTY）…')
        $k = Start-Keeper $info.boot
        $null = Invoke-KeeperRun -Command "cd $Remote && ./gl_candidate > chain.log 2>&1; echo CHAIN_DONE" `
            -PipeName $k.pipe -LogPath $k.log -WaitMs 240000
        $devCmd = ('cd {0}; TB=`grep -o "text=0x[0-9a-fA-F]*" chain.log | head -1 | cut -d= -f2`; echo TB=$TB; grep -a "phase=arm" chain.log | tail -1' -f $Remote)
        $probe = Invoke-Adb @('shell', $devCmd) 30
        if ($probe) { Say-Root ('   ' + ($probe -replace "`n", ' | ')) }
        if ($probe -match 'TB=(0x[0-9a-fA-F]+)') { $textBase = $Matches[1] }
        if ($probe -match 'phase=arm ok=1' -and $textBase) { break }
        Say-Root '   本次未通过（详见设备上的 /data/local/tmp/gl305/chain.log）'
    }
    if (-not $textBase) {
        $load = Invoke-Adb @('shell', 'cat /proc/loadavg') 20
        Fail ('提权链没成功。当前 load=' + $load + '。若第一个数字 > 20，请重启手机后重试。')
    }
    Say-Root ('   text_base = ' + $textBase)

    Say-Root '3/5 关闭 SELinux 拦截 + tmpfs + Magisk…'
    $bootOut = Invoke-KeeperRun -Command "sh $Remote/glboot.sh $textBase" -PipeName $k.pipe -LogPath $k.log -WaitMs 220000
    Say-Root (($bootOut | Out-String).Trim())
    $receipt = Invoke-Adb @('shell', "cat $Remote/glboot_receipt.txt") 30
    Say-Root $receipt
    if ($receipt -notmatch 'GLBOOT_OK') {
        if ($receipt -match 'uid=2000') { Fail '提权的交互式 shell 已被回收，请重启手机后重试。' }
        Fail '安装 Magisk 失败，收据见上。'
    }
    Say-Root '4/5 校验…'
    Step-Status
    Say-Root '5/5 完成。'
}

function Step-Status {
    $s = Get-RootStatus
    Say-Root '=== 当前状态 ==='
    Say-Root ('boot=' + $s.boot + '   load=' + $s.load)
    if ($s.magiskd) { Say-Root ('magiskd=' + $s.magiskd) } else { Say-Root 'magiskd=未运行' }
    if ($s.magisk) { Say-Root ('magisk=' + $s.magisk) } else { Say-Root 'magisk=未安装' }
    if ($s.su) { Say-Root ('su=' + $s.su) } else { Say-Root 'su=不可用' }
    Say-Root ('系统服务数=' + $s.services)
    return $s
}

function Step-InstallManager {
    $apk = Join-Path $script:GlCtx.PayloadDir 'Magisk-v31.1.apk'
    if (-not (Test-Path -LiteralPath $apk)) { Fail ('缺少 ' + $apk) }
    Say-Root '=== 安装 Magisk 管理器 ==='
    & $script:GlCtx.Adb -s $script:GlCtx.Serial push $apk "$($script:GlCtx.Remote)/magisk.apk" | Out-Null
    $r = Invoke-Adb @('shell', "pm install -r $($script:GlCtx.Remote)/magisk.apk") 180
    Say-Root $r
    if ($r -notmatch 'Success') { Fail '安装失败：请解锁屏幕后重试。' }
    Invoke-Adb @('shell', 'monkey -p com.topjohnwu.magisk -c android.intent.category.LAUNCHER 1') 60 | Out-Null
    Say-Root '已安装并打开管理器'
}

function Step-InstallMT {
    $apk = Join-Path $script:GlCtx.PayloadDir 'MT.apk'
    if (-not (Test-Path -LiteralPath $apk)) { Fail '缺少 payload\MT.apk' }
    Say-Root '=== 安装 MT 管理器并授权 root ==='
    & $script:GlCtx.Adb -s $script:GlCtx.Serial push $apk "$($script:GlCtx.Remote)/mt.apk" | Out-Null
    $r = Invoke-Adb @('shell', "pm install -r $($script:GlCtx.Remote)/mt.apk") 240
    Say-Root $r
    if ($r -notmatch 'Success') { Fail '安装失败：请解锁屏幕后重试。' }
    $uidLine = Invoke-Adb @('shell', "pm list packages -U 2>/dev/null | grep bin.mt.plus") 60
    if (-not $uidLine) { Fail '没有查到 MT 的 uid。' }
    $uid = ($uidLine -split 'uid:')[1].Trim()
    Say-Root ('MT uid = ' + $uid)
    Push-Text (Join-Path $script:GlCtx.PayloadDir 'grant.sh') "$($script:GlCtx.Remote)/grant.sh"
    Say-Root ((Invoke-Adb @('shell', "/debug_ramdisk/su -c 'sh $($script:GlCtx.Remote)/grant.sh $uid 2'") 60))
    Start-Sleep -Seconds 4
    $check = Invoke-Adb @('shell', '/debug_ramdisk/su -c id') 60
    if ($check) { Say-Root ('su 自检=' + ($check -split "`n")[0]) } else { Say-Root 'su 自检=不可用（先做一键 Root）' }
    Say-Root 'MT 已授权（打开 MT → 终端 → su）'
}

function Step-Rollback {
    Say-Root '=== 回滚 ==='
    if (Get-PidOf 'magiskd') {
        Invoke-Adb @('shell', "/debug_ramdisk/su -c 'kill -9 '$(pidof magiskd)") 60 | Out-Null
        Say-Root '已请求停止 magiskd'
    } else {
        Say-Root 'magiskd 未运行'
    }
    Say-Root ('enforce=' + (Invoke-Adb @('shell', 'cat /sys/fs/selinux/enforce') 30))
    Say-Root 'SELinux 指针与临时挂载会随重启彻底清除，建议重启手机完成还原。'
}

function Step-SystemFix {
    Say-Root '=== 系统修复 / 回退（调用本机 HiSuite）==='
    $info = Step-Check
    $rel = Invoke-Adb @('shell', 'getprop ro.build.version.release') 30
    $inc = Invoke-Adb @('shell', 'getprop ro.build.version.incremental') 30
    $fp = @('FIX_RECEIPT ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
            'model=' + $info.model, 'android=' + $rel, 'display_id=' + $info.display,
            'incremental=' + $inc, 'boot_id=' + $info.boot)
    $rcpt = Join-Path $script:GlCtx.SessionDir ('before-fix-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
    $fp | Set-Content -LiteralPath $rcpt -Encoding UTF8
    $fp | ForEach-Object { Say-Root $_ }
    $hs = 'C:\Program Files (x86)\HiSuite\HiSuite.exe'
    if (-not (Test-Path -LiteralPath $hs)) { Fail '没找到 HiSuite。' }
    Start-Process -FilePath $hs | Out-Null
    Say-Root '已启动 HiSuite：系统更新 → 修复（同版本，最稳）；历史版本能不能降由服务器决定。'
    $oldDisp = $info.display; $oldInc = $inc; $oldBoot = $info.boot
    $deadline = (Get-Date).AddMinutes(20)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        $dev = (& $script:GlCtx.Adb devices 2>&1 | Out-String)
        if ($dev -notmatch "$($script:GlCtx.Serial)\s+device") { Say-Root '   手机暂时不可见（升级中），继续等待…'; continue }
        $nb = Invoke-Adb @('shell', 'cat /proc/sys/kernel/random/boot_id') 20
        $nd = Invoke-Adb @('shell', 'getprop ro.build.display.id') 20
        $ni = Invoke-Adb @('shell', 'getprop ro.build.version.incremental') 20
        if ($nd -ne $oldDisp -or $ni -ne $oldInc) { Say-Root ('版本已变化：' + $oldDisp + ' → ' + $nd); return }
        if ($nb -ne $oldBoot) { Say-Root '同版本修复完成（手机已重启）。'; return }
    }
    Say-Root '等待超时：请回到 HiSuite 看进度。'
}

function Step-LocalRepair {
    Say-Root '=== 同版本本地修复（dload）==='
    $info = Step-Check
    Say-Root ('本机版本：' + $info.display)
    $fw = Join-Path $script:GlCtx.PayloadDir 'firmware\update.zip'
    if (-not (Test-Path -LiteralPath $fw)) {
        Say-Root ('没有固件包：' + $fw)
        Say-Root '把与本机【完全同版本】的官方 update.zip 放到 payload\firmware\ 再点一次。'
        return
    }
    Invoke-Adb @('shell', 'mkdir -p /sdcard/dload; rm -f /sdcard/dload/update.zip') 30 | Out-Null
    Say-Root '推送固件包（几个 GB，别拔线）…'
    & $script:GlCtx.Adb -s $script:GlCtx.Serial push $fw '/sdcard/dload/update.zip' | Out-Null
    Say-Root ('校验：' + (Invoke-Adb @('shell', 'ls -l /sdcard/dload/update.zip') 30))
    Say-Root '进 eRecovery：关机 → 音量+ 与电源 → 从存储卡升级 → dload/update.zip'
}
