# 打包.ps1 — 把工具箱打成可直接发给别人的 zip
#
# 用法：右键「使用 PowerShell 运行」，或在终端里执行
#   powershell -NoProfile -ExecutionPolicy Bypass -File 打包.ps1
#
# 产物：dist\TAS-AL00-Root工具箱-<日期>.zip
# 内容：工具箱.bat / GhostRootToolbox.ps1 / README.md / payload\（含 adb、Magisk、MT）

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSCommandPath
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null

$required = @(
    '工具箱.bat', 'GhostRootToolbox.ps1', 'README.md',
    'payload\gl_candidate', 'payload\krw_client', 'payload\sid_probe', 'payload\mountprobe',
    'payload\glboot.sh', 'payload\glroot.sh', 'payload\grant.sh', 'payload\Tas305AdbKeeper.exe',
    'payload\Magisk-v31.1.apk', 'payload\MT.apk',
    'payload\magiskbin\magisk', 'payload\magiskbin\magiskpolicy', 'payload\magiskbin\busybox',
    'payload\platform-tools\adb.exe', 'payload\platform-tools\AdbWinApi.dll',
    'payload\platform-tools\AdbWinUsbApi.dll'
)
$missing = $required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root $_)) }
if ($missing) {
    Write-Host '缺少以下文件，无法打包：'
    $missing | ForEach-Object { Write-Host ('  - ' + $_) }
    exit 1
}

$stamp = Get-Date -Format 'yyyyMMdd'
$zip = Join-Path $dist ("TAS-AL00-Root工具箱-" + $stamp + ".zip")
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }

$staging = Join-Path $env:TEMP ('toolbox_stage_' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $staging | Out-Null
Copy-Item -Recurse -Force (Join-Path $root '*') $staging -Exclude @('logs', 'dist')
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal
Remove-Item -Recurse -Force $staging

$size = [math]::Round((Get-Item -LiteralPath $zip).Length / 1MB, 1)
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
Write-Host ('打包完成：' + $zip)
Write-Host ('大小：' + $size + ' MB   SHA256：' + $hash)
Write-Host '把整个 zip 发给对方，解压后双击「工具箱.bat」即可。'
