$ErrorActionPreference = 'Stop'

$clang = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang.cmd'
$llvmNm = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe'
$llvmObjdump = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe'
$llvmReadelf = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe'
$llvmStrings = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-strings.exe'

$common = @(
    '-static', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
    '-ffunction-sections', '-fdata-sections', '-Isource',
    '-Wl,--gc-sections', '-Wl,-z,relro', '-Wl,-z,noexecstack',
    'diagnostics\scoped_sid_probe.c', 'source\tasksec_capture.c'
)

Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force -Path 'diagnostics\build' | Out-Null
    $offline = 'diagnostics\build\scoped_sid_probe_offline'
    $live = 'diagnostics\build\scoped_sid_probe_live_candidate_DO_NOT_RUN'
    $probeObject = 'diagnostics\build\scoped_sid_probe_live_candidate.o'
    $captureObject = 'diagnostics\build\tasksec_capture_live_candidate.o'
    $probeIr = 'diagnostics\build\scoped_sid_probe_live_candidate.ll'
    $captureIr = 'diagnostics\build\tasksec_capture_live_candidate.ll'

    & $clang @common '-DTAS305_ENABLE_LIVE_PROBE=0' '-o' $offline
    if ($LASTEXITCODE -ne 0) {
        throw "offline NDK clang failed with exit code $LASTEXITCODE"
    }

    & $clang @common '-DTAS305_ENABLE_LIVE_PROBE=1' '-o' $live
    if ($LASTEXITCODE -ne 0) {
        throw "live-candidate NDK clang failed with exit code $LASTEXITCODE"
    }

    & $clang -O2 -Wall -Wextra -Werror -pthread -ffunction-sections `
        -fdata-sections '-Isource' '-DTAS305_ENABLE_LIVE_PROBE=1' `
        -c 'diagnostics\scoped_sid_probe.c' '-o' $probeObject
    if ($LASTEXITCODE -ne 0) {
        throw "probe object compile failed with exit code $LASTEXITCODE"
    }
    & $clang -O2 -Wall -Wextra -Werror -pthread -ffunction-sections `
        -fdata-sections '-Isource' '-DTAS305_ENABLE_LIVE_PROBE=1' `
        -c 'source\tasksec_capture.c' '-o' $captureObject
    if ($LASTEXITCODE -ne 0) {
        throw "capture object compile failed with exit code $LASTEXITCODE"
    }
    & $clang -O2 -S -emit-llvm -Wall -Wextra -Werror -pthread `
        '-Isource' '-DTAS305_ENABLE_LIVE_PROBE=1' `
        'diagnostics\scoped_sid_probe.c' '-o' $probeIr
    if ($LASTEXITCODE -ne 0) {
        throw "probe LLVM IR compile failed with exit code $LASTEXITCODE"
    }
    & $clang -O2 -S -emit-llvm -Wall -Wextra -Werror -pthread `
        '-Isource' '-DTAS305_ENABLE_LIVE_PROBE=1' `
        'source\tasksec_capture.c' '-o' $captureIr
    if ($LASTEXITCODE -ne 0) {
        throw "capture LLVM IR compile failed with exit code $LASTEXITCODE"
    }

    $analyzerCommon = @(
        '--analyze', '-Wall', '-Wextra', '-Werror', '-pthread', '-Isource',
        '-DTAS305_ENABLE_LIVE_PROBE=1'
    )
    $probeAnalyzerOutput = @(
        & $clang @analyzerCommon 'diagnostics\scoped_sid_probe.c' 2>&1
    )
    $probeAnalyzerExit = $LASTEXITCODE
    if ($probeAnalyzerExit -ne 0 -or $probeAnalyzerOutput.Count) {
        $probeAnalyzerOutput | ForEach-Object { Write-Output $_ }
        throw "probe static analyzer produced diagnostics or exited $probeAnalyzerExit"
    }
    $captureAnalyzerOutput = @(
        & $clang @analyzerCommon 'source\tasksec_capture.c' 2>&1
    )
    $captureAnalyzerExit = $LASTEXITCODE
    if ($captureAnalyzerExit -ne 0 -or $captureAnalyzerOutput.Count) {
        $captureAnalyzerOutput | ForEach-Object { Write-Output $_ }
        throw "capture static analyzer produced diagnostics or exited $captureAnalyzerExit"
    }
    Write-Output 'CLANG_STATIC_ANALYZER result=PASS diagnostics=0 sources=2'

    Write-Output 'HASHES'
    $probeInputs = @(
        'diagnostics\scoped_sid_probe.c',
        'source\tasksec_capture.c',
        'source\tasksec_capture.h',
        'source\target.h',
        'source\krw_broker.h'
    )
    $lockedInputs = $probeInputs + @(
        'source\krw_broker.c',
        'tools\test_scoped_sid_probe_model.ps1',
        'build_scoped_sid_probe.ps1'
    )
    Get-FileHash -Algorithm SHA256 -LiteralPath ($lockedInputs + @($offline, $live))

    Write-Output 'ELF_HEADERS'
    & $llvmReadelf -h -l $offline
    if ($LASTEXITCODE -ne 0) { throw 'llvm-readelf offline failed' }
    & $llvmReadelf -h -l $live
    if ($LASTEXITCODE -ne 0) { throw 'llvm-readelf live candidate failed' }

    Write-Output 'OFFLINE_LIVE_MARKER_SCAN'
    $offlineMarkers = & $llvmStrings $offline | Select-String -Pattern 'GHOSTLOCK_KRW_SOCKET|SCOPED_SID_MUTATED|SCOPED_SID_PIN_READY|SIDPINHOLD|--live-probe|u:r:init:s0|/proc/sys/kernel/random/boot_id'
    if ($offlineMarkers) {
        $offlineMarkers | ForEach-Object { $_.Line }
        throw 'offline artifact unexpectedly contains live-probe markers'
    }
    Write-Output 'OFFLINE_LIVE_MARKER_SCAN result=PASS'

    Write-Output 'LIVE_ENTRY_SCAN'
    $liveStrings = & $llvmStrings $live
    $requiredMarkers = @(
        'SCOPED_SID_MUTATED',
        'SCOPED_SID_PIN_READY',
        'SCOPED_SID_PINNED_HOLD',
        'cleanup=task_exit_and_file_cred_pin',
        'SIDPINHOLD',
        '--live-probe',
        'u:r:init:s0',
        '/proc/sys/kernel/random/boot_id'
    )
    foreach ($marker in $requiredMarkers) {
        if (-not ($liveStrings | Select-String -SimpleMatch $marker)) {
            throw "live candidate missing marker: $marker"
        }
    }
    $liveStrings | Select-String -Pattern 'SCOPED_SID_MUTATED|SCOPED_SID_PIN_READY|SCOPED_SID_PINNED_HOLD|cleanup=task_exit_and_file_cred_pin|SIDPINHOLD|--live-probe|u:r:init:s0|/proc/sys/kernel/random/boot_id'
    if ($LASTEXITCODE -ne 0) { throw 'llvm-strings live scan failed' }

    Write-Output 'ALL_OBJECTS_FORBIDDEN_REFERENCE_SCAN'
    $forbiddenReferences = & $llvmNm -u $probeObject $captureObject | Select-String -Pattern ' mount$| umount| pivot_root| reboot| kexec| init_module| finit_module| delete_module| execve| execveat| setcon| setenforce| property_set'
    if ($LASTEXITCODE -ne 0) { throw 'llvm-nm object scan failed' }
    if ($forbiddenReferences) {
        $forbiddenReferences | ForEach-Object { $_.Line }
        throw 'probe object references a forbidden state-changing API'
    }

    $sourceText = ($probeInputs | Where-Object { $_ -match '\.(c|h)$' } | ForEach-Object {
        Get-Content -LiteralPath $_ -Raw
    }) -join "`n"
    if ($sourceText -match '(?m)\b(mount|umount|pivot_root|reboot|kexec|init_module|finit_module|delete_module|execve|execveat|setcon|setenforce|property_set)\s*\(') {
        throw 'source contains a forbidden state-changing call'
    }
    $probeSource = Get-Content -LiteralPath 'diagnostics\scoped_sid_probe.c' -Raw
    if ($probeSource -match '\bTAS305_KRW_READ\b' -or
        $probeSource -match '\bbroker_read') {
        throw 'live probe must not issue a broker read before or after the pinned write'
    }
    if ($probeSource -match '(?m)\b(sendto|sendmmsg|writev|pwrite|pwritev)\s*\(' -or
        $probeSource -match '(?m)\b(__asm__|__asm|asm)\b') {
        throw 'probe source contains an unaccounted direct transport/write path'
    }
    $syscallSites = [regex]::Matches(
        $sourceText,
        '(?m)\bsyscall\s*\(\s*([A-Za-z_][A-Za-z0-9_]*|[0-9]+)'
    )
    $allSyscallTokens = ([regex]::Matches(
        $sourceText,
        '(?m)\bsyscall\s*\('
    )).Count
    if ($syscallSites.Count -ne $allSyscallTokens) {
        throw 'a syscall first argument is not a directly audited token'
    }
    $expectedSyscalls = @{
        SYS_futex = 3
        SYS_capget = 1
        SYS_getdents64 = 1
        SYS_perf_event_open = 2
    }
    $observedSyscalls = @{}
    foreach ($site in $syscallSites) {
        $token = $site.Groups[1].Value
        if (-not $expectedSyscalls.ContainsKey($token)) {
            throw "unapproved raw syscall token: $token"
        }
        $observedSyscalls[$token] = 1 + [int]$observedSyscalls[$token]
    }
    foreach ($entry in $expectedSyscalls.GetEnumerator()) {
        if ([int]$observedSyscalls[$entry.Key] -ne $entry.Value) {
            throw "unexpected $($entry.Key) source count"
        }
    }
    $writeOpSites = ([regex]::Matches(
        $probeSource,
        '(?m)\bTAS305_KRW_WRITE_CMP\b'
    )).Count
    if ($writeOpSites -ne 2) {
        throw "expected only request construction and wrapper validation for op=5, found $writeOpSites"
    }
    $compareWriteSites = ([regex]::Matches(
        $probeSource,
        '(?m)\bbroker_send_tasksec_write\s*\('
    )).Count
    if ($compareWriteSites -ne 2) {
        throw "expected one pinned-write call plus its definition, found $compareWriteSites sites"
    }
    $disassembly = & $llvmObjdump -d $live
    if ($LASTEXITCODE -ne 0) { throw 'llvm-objdump live candidate failed' }
    $writeCalls = ([regex]::Matches(
        ($disassembly -join "`n"),
        '(?m)\bbl\s+0x[0-9a-f]+\s+<broker_send_tasksec_write>'
    )).Count
    if ($writeCalls -ne 1) {
        throw "expected one final-ELF pinned-write call, found $writeCalls"
    }
    $probeObjectDisassembly = & $llvmObjdump -dr $probeObject
    if ($LASTEXITCODE -ne 0) { throw 'llvm-objdump probe object failed' }
    $probeObjectText = $probeObjectDisassembly -join "`n"
    $expectedRelocations = @{
        send = 3
        sendmsg = 1
        write = 1
    }
    foreach ($entry in $expectedRelocations.GetEnumerator()) {
        $count = ([regex]::Matches(
            $probeObjectText,
            "R_AARCH64_CALL26\s+$([regex]::Escape($entry.Key))\b"
        )).Count
        if ($count -ne $entry.Value) {
            throw "unexpected $($entry.Key) relocation count: $count"
        }
    }
    $probeIrText = Get-Content -LiteralPath $probeIr -Raw
    $captureIrText = Get-Content -LiteralPath $captureIr -Raw
    $combinedIr = $probeIrText + "`n" + $captureIrText
    if ($combinedIr -match '(?m)\b(?:call|invoke|callbr)\b[^@\r\n]*%[-A-Za-z0-9_.]+\s*\(' -or
        $combinedIr -match '(?m)\b(?:call|invoke|callbr)\b[^\r\n]*\basm\b') {
        throw 'LLVM IR contains an indirect call or inline assembly escape path'
    }
    $irExpectedCalls = @{
        send = 3
        sendmsg = 1
        write = 1
        syscall = 8
    }
    foreach ($entry in $irExpectedCalls.GetEnumerator()) {
        $count = ([regex]::Matches(
            $combinedIr,
            "(?m)\b(?:call|invoke)\b[^\r\n]*@$([regex]::Escape($entry.Key))\("
        )).Count
        if ($count -ne $entry.Value) {
            throw "unexpected LLVM IR $($entry.Key) call count: $count"
        }
    }
    if ($combinedIr -match '(?m)\b(?:call|invoke)\b[^\r\n]*@(sendto|sendmmsg|writev|pwrite|pwritev|dlsym)\(') {
        throw 'LLVM IR contains an alternate transport/write call'
    }
    $irSyscallSites = [regex]::Matches(
        $combinedIr,
        '(?m)\b(?:call|invoke)\b[^\r\n]*@syscall\(i64 noundef ([0-9]+)'
    )
    $expectedIrSyscalls = @{
        '98' = 3
        '90' = 1
        '61' = 2
        '241' = 2
    }
    $observedIrSyscalls = @{}
    foreach ($site in $irSyscallSites) {
        $number = $site.Groups[1].Value
        if (-not $expectedIrSyscalls.ContainsKey($number)) {
            throw "unapproved LLVM IR syscall number: $number"
        }
        $observedIrSyscalls[$number] = 1 + [int]$observedIrSyscalls[$number]
    }
    foreach ($entry in $expectedIrSyscalls.GetEnumerator()) {
        if ([int]$observedIrSyscalls[$entry.Key] -ne $entry.Value) {
            throw "unexpected LLVM IR syscall $($entry.Key) count"
        }
    }
    $writeFunction = & $llvmObjdump -d `
        '--disassemble-symbols=broker_send_tasksec_write' $live
    if ($LASTEXITCODE -ne 0) { throw 'llvm-objdump write function failed' }
    $writeFunctionText = $writeFunction -join "`n"
    if ($writeFunctionText -notmatch '(?m)\bcmp\s+w\d+, #0x5\b' -or
        $writeFunctionText -notmatch '(?m)\bcmp\s+w\d+, #0x18\b') {
        throw 'final write wrapper does not enforce op=5 and length=24'
    }
    Write-Output 'PROBE_PINNED_WRITE_SCAN result=PASS client_calls=1 op=5 bytes=24'
    Write-Output 'PROBE_NO_EXTRA_BROKER_READ_SCAN result=PASS'
    Write-Output 'PROBE_TRANSPORT_RELOCATION_SCAN result=PASS send=3 sendmsg=1 write=1'
    Write-Output 'PROBE_LLVM_IR_CALL_SCAN result=PASS indirect=0 send=3 sendmsg=1 write=1 syscall=8'
    Write-Output 'PROBE_LLVM_IR_SYSCALL_SCAN result=PASS futex=3 capget=1 getdents64=2 perf_event_open=2'
    Write-Output 'PROBE_RAW_SYSCALL_LEDGER result=PASS futex=3 capget=1 getdents64=1 perf_event_open=2'
    Write-Output 'ALL_OBJECTS_FORBIDDEN_REFERENCE_SCAN result=PASS'
} finally {
    Pop-Location
}
