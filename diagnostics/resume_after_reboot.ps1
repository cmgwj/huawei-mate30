# resume_after_reboot.ps1 — one-shot resume once adb is back.
#
# 1. waits for the device, 2. stages the 104.2.0.120 artifacts, 3. runs the
# adapted chain inside a PTY keeper, 4. extracts text_base from the chain log,
# 5. runs glboot.sh (permissive -> tmpfs -> Magisk -> su), 6. verifies uid 0.
#
# usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\adapt\resume_after_reboot.ps1 [-WaitSeconds 900]
param(
    [int]$WaitSeconds = 900,
    [string]$Serial = '<DEVICE_SERIAL>',
    [string]$Adb = 'C:\Users\<user>\Documents\Codex\2026-10-04\di\work\platform-tools\adb.exe'
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$remote = '/data/local/tmp/gl305'
$dir = Join-Path $root ("analysis\live_sessions\resume_" + (Get-Date -Format yyyyMMdd_HHmm))
New-Item -ItemType Directory -Force -Path $dir | Out-Null

function Say($m) { Write-Output ("[resume] " + $m) }

# ---- 1. wait for device -----------------------------------------------------
$deadline = (Get-Date).AddSeconds($WaitSeconds)
while ((Get-Date) -lt $deadline) {
    $d = (& $Adb devices 2>&1 | Out-String)
    if ($d -match "$Serial\s+device") { Say 'device online'; break }
    if ($d -match "$Serial\s+unauthorized") { Say 'UNAUTHORIZED: tap 允许 USB 调试 on the phone'; return 2 }
    Start-Sleep -Seconds 5
}
$d = (& $Adb devices 2>&1 | Out-String)
if ($d -notmatch "$Serial\s+device") { Say 'device never appeared'; return 3 }

# ---- 2. stage artifacts -----------------------------------------------------
& $Adb -s $Serial shell "mkdir -p $remote" | Out-Null
$payloads = @(
    @{ local = 'build\tas305_ghostlock_device_candidate_NOT_TESTED'; remote = "$remote/gl_candidate"; name = 'gl_candidate' },
    @{ local = 'build\sid_probe_v4120'; remote = "$remote/sid_probe"; name = 'sid_probe' },
    @{ local = 'build\tas305_krw_client'; remote = "$remote/krw_client"; name = 'krw_client' },
    @{ local = 'build\mountprobe_c68b71c0'; remote = "$remote/mountprobe"; name = 'mountprobe' },
    @{ local = 'tools\oneclick\glboot.sh'; remote = "$remote/glboot.sh"; name = 'glboot' },
    @{ local = 'tools\toolbox\payload\grant.sh'; remote = "$remote/grant.sh"; name = 'grant' }
)
foreach ($p in $payloads) {
    $lp = Join-Path $root $p.local
    if (-not (Test-Path $lp)) { Say ("MISSING " + $p.local); continue }
    & $Adb -s $Serial push $lp $p.remote 2>$null | Out-Null
    Say ("pushed " + $p.name)
}
& $Adb -s $Serial shell "chmod 0755 $remote/gl_candidate $remote/sid_probe $remote/krw_client $remote/mountprobe $remote/grant.sh; chmod 0644 $remote/glboot.sh"
# verify the pushed candidate really is this build (silent push failures cost a whole run)
$localHash = (Get-FileHash (Join-Path $root 'build\tas305_ghostlock_device_candidate_NOT_TESTED') -Algorithm SHA256).Hash.Substring(0, 16).ToLower()
$remoteHash = (& $Adb -s $Serial shell "sha256sum $remote/gl_candidate 2>/dev/null | cut -c1-16" 2>$null | Out-String).Trim()
if ($remoteHash -ne $localHash) { Say ("PUSH MISMATCH local=$localHash remote=$remoteHash — aborting"); return 7 }
Say ("candidate hash verified " + $remoteHash)

# magisk payload
$mb = Join-Path $root 'tools\toolbox\payload\magiskbin'
if (Test-Path $mb) {
    & $Adb -s $Serial shell "mkdir -p $remote/magiskbin" | Out-Null
    foreach ($f in Get-ChildItem $mb -File) {
        & $Adb -s $Serial push $f.FullName "$remote/magiskbin/$($f.Name)" 2>$null | Out-Null
    }
    & $Adb -s $Serial shell "chmod 0755 $remote/magiskbin/*"
    Say 'pushed magiskbin'
}

# ---- 3. run the chain inside a PTY -----------------------------------------
$keeper = Join-Path $root 'tools\host_session_keeper\build\Tas305AdbKeeper.exe'
$pipe = 'tas305_resume'
Start-Process -FilePath $keeper -ArgumentList @('serve', '--adb', $Adb, '--serial', $Serial,
    '--pipe', $pipe, '--log', (Join-Path $dir 'keeper.log'), '--state', (Join-Path $dir 'keeper.state')) -WindowStyle Hidden
Start-Sleep -Seconds 6
. ([scriptblock]::Create((Get-Content (Join-Path $root 'tools\host_session_keeper\ks_logged.inc.ps1') -Raw)))
Invoke-KeeperRun -Command "cd $remote && ./gl_candidate > chain.log 2>&1; echo CHAIN_DONE" `
    -PipeName $pipe -LogPath (Join-Path $dir 'keeper.log') -WaitMs 500000 | Out-Null

$log = & $Adb -s $Serial shell "cat $remote/chain.log" 2>&1 | Out-String
Set-Content -Path (Join-Path $dir 'chain.log') -Value $log -Encoding UTF8
Say '--- chain gates ---'
($log -split "`n" | Where-Object { $_ -match 'FINAL_|KRW_BROKER|ROOT_PREPARE|RESULT=|ABORT|CROSS task' } | Select-Object -Last 12) | ForEach-Object { Say $_.Trim() }

$m = [regex]::Match($log, 'text=(0x[0-9a-fA-F]+)')
if (-not $m.Success) { $m = [regex]::Match($log, 'text_base=0x([0-9a-fA-F]+)') }
if (-not $m.Success) { Say 'no text_base in chain log — chain did not reach bind'; return 4 }
$textBase = $m.Groups[1].Value
Say ("text_base=" + $textBase)

if ($log -notmatch 'KRW_BROKER_IDENTITY_GATE phase=arm ok=1') {
    Say 'broker not armed yet — stopping before permissive'
    return 5
}

# ---- 4. permissive -> tmpfs -> Magisk -> su --------------------------------
Invoke-KeeperRun -Command "cd $remote && sh glboot.sh $textBase 2000 $remote/magiskbin 0x3c7f000 > glboot.log 2>&1; echo GLBOOT_DONE" `
    -PipeName $pipe -LogPath (Join-Path $dir 'keeper.log') -WaitMs 300000 | Out-Null
$gl = & $Adb -s $Serial shell "cat $remote/glboot.log" 2>&1 | Out-String
Set-Content -Path (Join-Path $dir 'glboot.log') -Value $gl -Encoding UTF8
Say '--- glboot ---'
($gl -split "`n" | Where-Object { $_ -match 'GLBOOT|PERM_|magisk|su' } | Select-Object -Last 12) | ForEach-Object { Say $_.Trim() }

# ---- 5. verify -------------------------------------------------------------
$id = & $Adb -s $Serial shell "su -c id" 2>&1 | Out-String
Say ('su -c id => ' + $id.Trim())
Say ("receipts in " + $dir)
if ($id -match 'uid=0') { Say 'SUCCESS uid=0'; return 0 } else { Say 'su not root'; return 6 }
