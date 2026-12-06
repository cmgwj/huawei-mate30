$ErrorActionPreference = 'Stop'

$toolBin = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin'
$clang = Join-Path $toolBin 'aarch64-linux-android35-clang.cmd'
$clangExe = Join-Path $toolBin 'clang.exe'
$lld = Join-Path $toolBin 'ld.lld.exe'
$llvmNm = Join-Path $toolBin 'llvm-nm.exe'
$llvmReadelf = Join-Path $toolBin 'llvm-readelf.exe'
$llvmStrings = Join-Path $toolBin 'llvm-strings.exe'
$vcvars = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat'
$msvcRoot = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231'
$hostCl = Join-Path $msvcRoot 'bin\Hostx64\x64\cl.exe'
$hostLink = Join-Path $msvcRoot 'bin\Hostx64\x64\link.exe'
$pwsh = 'C:\Users\<user>\.cache\<runtime>\dependencies\native\powershell\pwsh.exe'
$winps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

$projectRoot = $PSScriptRoot
$sourceDir = Join-Path $projectRoot 'source'
$diagnosticsDir = Join-Path $projectRoot 'diagnostics'
$candidateSource = Join-Path $diagnosticsDir 'bootchain_metadata_candidate.c'
$tasksecSource = Join-Path $sourceDir 'tasksec_capture.c'
$policySource = Join-Path $sourceDir 'bootchain_lifecycle_policy.c'
$policyHeader = Join-Path $sourceDir 'bootchain_lifecycle_policy.h'
$hostTestSource = Join-Path $projectRoot 'tools\bootchain_lifecycle_policy_host_test.c'
$dependencyExporter = Join-Path $projectRoot `
    'tools\export_bootchain_dependency_manifests.ps1'

$warnings = @(
    '-Wall', '-Wextra', '-Werror', '-Wconversion', '-Wsign-conversion',
    '-Wshadow', '-Wformat=2', '-Wstrict-prototypes'
)
$common = @('-pthread', "-I$sourceDir", "-I$diagnosticsDir")
$fixtureDefines = @(
    '-DTAS305_ENABLE_BOOTCHAIN_DISCOVERY=1',
    '-DTAS305_BOOTCHAIN_OFFLINE_FIXTURE=1'
)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Utf8Lines {
    param([string]$Path, [string[]]$Lines)
    [System.IO.File]::WriteAllLines($Path, $Lines, $utf8NoBom)
}

function Build-ArtifactSet {
    param([string]$Directory)
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    $offlineElf = Join-Path $Directory 'bootchain_metadata_offline'
    $fixtureElf = Join-Path $Directory `
        'bootchain_metadata_fixture_OFFLINE_DO_NOT_RUN'
    $candidateObject = Join-Path $Directory 'bootchain_metadata_fixture.o'
    $tasksecObject = Join-Path $Directory 'tasksec_capture.o'
    $policyObject = Join-Path $Directory 'bootchain_lifecycle_policy.o'
    $fixtureIr = Join-Path $Directory 'bootchain_metadata_fixture.ll'
    $callgraphIr = Join-Path $Directory `
        'bootchain_metadata_fixture_callgraph.ll'
    $policyIr = Join-Path $Directory 'bootchain_lifecycle_policy.ll'

    & $clang -O2 @warnings @common -static -ffunction-sections `
        -fdata-sections '-DTAS305_ENABLE_BOOTCHAIN_DISCOVERY=0' `
        $candidateSource '-Wl,--gc-sections' '-Wl,--build-id=none' `
        -o $offlineElf
    if ($LASTEXITCODE -ne 0) { throw 'offline artifact build failed' }

    & $clang -O2 @warnings @common -ffunction-sections -fdata-sections `
        @fixtureDefines -c $candidateSource `
        -o $candidateObject
    if ($LASTEXITCODE -ne 0) { throw 'candidate object build failed' }
    & $clang -O2 @warnings @common -ffunction-sections -fdata-sections `
        -c $tasksecSource -o $tasksecObject
    if ($LASTEXITCODE -ne 0) { throw 'tasksec object build failed' }
    & $clang -O2 @warnings @common -ffunction-sections -fdata-sections `
        -c $policySource -o $policyObject
    if ($LASTEXITCODE -ne 0) { throw 'policy object build failed' }

    # No section GC: the fixture refuses execution, while retaining every
    # production branch for IR/ELF inspection.  Persistent objects make the
    # exact linker input set independently hashable.
    & $clang -static -pthread $candidateObject $tasksecObject $policyObject `
        '-Wl,--build-id=none' -o $fixtureElf
    if ($LASTEXITCODE -ne 0) { throw 'fixture artifact build failed' }

    & $clang -O2 @warnings @common @fixtureDefines -S -emit-llvm `
        $candidateSource -o $fixtureIr
    if ($LASTEXITCODE -ne 0) { throw 'optimized candidate IR build failed' }
    & $clang -O0 -fno-inline @warnings @common @fixtureDefines -S `
        -emit-llvm $candidateSource -o $callgraphIr
    if ($LASTEXITCODE -ne 0) { throw 'callgraph candidate IR build failed' }
    & $clang -O0 -fno-inline @warnings @common -S -emit-llvm `
        $policySource -o $policyIr
    if ($LASTEXITCODE -ne 0) { throw 'policy IR build failed' }

    return [pscustomobject]@{
        OfflineElf = $offlineElf
        FixtureElf = $fixtureElf
        CandidateObject = $candidateObject
        TasksecObject = $tasksecObject
        PolicyObject = $policyObject
        FixtureIr = $fixtureIr
        CallgraphIr = $callgraphIr
        PolicyIr = $policyIr
    }
}

function Build-HostHarnessSet {
    param([string]$Directory, [string]$StableBuildDirectory)
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    New-Item -ItemType Directory -Force -Path $StableBuildDirectory | Out-Null
    $stageTestObject = Join-Path $StableBuildDirectory `
        'lifecycle_host_test.obj'
    $stagePolicyObject = Join-Path $StableBuildDirectory `
        'lifecycle_policy_host.obj'
    $stageExecutable = Join-Path $StableBuildDirectory `
        'bootchain_lifecycle_policy_host_test.exe'
    $compileTest = '"' + $hostCl +
        '" /nologo /c /O2 /W4 /WX /std:c17 /Brepro /I"' + $sourceDir +
        '" "' + $hostTestSource + '" /Fo:"' + $stageTestObject + '"'
    $compilePolicy = '"' + $hostCl +
        '" /nologo /c /O2 /W4 /WX /std:c17 /Brepro /I"' + $sourceDir +
        '" "' + $policySource + '" /Fo:"' + $stagePolicyObject + '"'
    $linkHost = '"' + $hostLink + '" /nologo /Brepro /OUT:"' +
        $stageExecutable + '" "' + $stageTestObject + '" "' +
        $stagePolicyObject + '"'
    $command = 'call "' + $vcvars + '" >nul && ' + $compileTest +
        ' && ' + $compilePolicy + ' && ' + $linkHost
    $output = @(& $env:COMSPEC /d /s /c $command 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $output | ForEach-Object { Write-Output $_ }
        throw 'host /Brepro harness build failed'
    }
    $testObject = Join-Path $Directory 'lifecycle_host_test.obj'
    $policyObject = Join-Path $Directory 'lifecycle_policy_host.obj'
    $executable = Join-Path $Directory `
        'bootchain_lifecycle_policy_host_test.exe'
    Copy-Item -Force -LiteralPath $stageTestObject -Destination $testObject
    Copy-Item -Force -LiteralPath $stagePolicyObject -Destination $policyObject
    Copy-Item -Force -LiteralPath $stageExecutable -Destination $executable
    return [pscustomobject]@{
        TestObject = $testObject
        PolicyObject = $policyObject
        Executable = $executable
    }
}

function Get-IrFunctionBody {
    param([string]$Ir, [string]$Name)
    $escaped = [regex]::Escape($Name)
    $match = [regex]::Match(
        $Ir, "(?ms)^define\b[^@]*@$escaped\([^\r\n]*\)[^{]*\{.*?^\}")
    if (-not $match.Success) { throw "IR function not found: $Name" }
    return $match.Value
}

function Get-ToolVersionLine {
    param([string]$Path)
    $saved = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $Path --version 2>&1)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    if ($exitCode -ne 0 -or -not $lines.Count) {
        return (Get-Item -LiteralPath $Path).VersionInfo.FileVersion
    }
    $versionLine = $lines | Where-Object {
        $_.ToString() -match '(?i)\bversion\s+[0-9]'
    } | Select-Object -First 1
    if ($versionLine) {
        return (($versionLine.ToString().Trim()) -replace "`t", ' ')
    }
    return (($lines[0].ToString().Trim()) -replace "`t", ' ')
}

Push-Location $projectRoot
try {
    foreach ($requiredTool in @(
        $clang, $clangExe, $lld, $llvmNm, $llvmReadelf, $llvmStrings,
        $vcvars, $hostCl, $hostLink, $pwsh, $winps, $dependencyExporter
    )) {
        if (-not (Test-Path -LiteralPath $requiredTool -PathType Leaf)) {
            throw "required tool missing: $requiredTool"
        }
    }

    $buildRoot = Join-Path $diagnosticsDir `
        'build\bootchain_metadata_phase12_offline_audit'
    New-Item -ItemType Directory -Force -Path $buildRoot | Out-Null
    $setA = Build-ArtifactSet (Join-Path $buildRoot 'A')
    $setB = Build-ArtifactSet (Join-Path $buildRoot 'B')

    $abKeys = @(
        'OfflineElf', 'FixtureElf', 'CandidateObject', 'TasksecObject',
        'PolicyObject',
        'FixtureIr', 'CallgraphIr', 'PolicyIr'
    )
    foreach ($key in $abKeys) {
        $hashA = (Get-FileHash -Algorithm SHA256 `
            -LiteralPath $setA.$key).Hash
        $hashB = (Get-FileHash -Algorithm SHA256 `
            -LiteralPath $setB.$key).Hash
        if ($hashA -ne $hashB) {
            throw "A/B reproducibility mismatch: $key"
        }
    }
    Write-Output (('BOOTCHAIN_AB_REBUILD result=PASS artifacts={0} ' +
                  'byte_identical=1') -f $abKeys.Count)

    $analyzerOutput = @(
        & $clang --analyze -O2 @warnings @common @fixtureDefines `
            $candidateSource 2>&1
        & $clang --analyze -O2 @warnings @common $policySource 2>&1
    )
    $analyzerExit = $LASTEXITCODE
    $analyzerOutput = @($analyzerOutput | Where-Object {
        $_ -ne $null -and $_.ToString().Length
    })
    if ($analyzerExit -ne 0 -or $analyzerOutput.Count) {
        $analyzerOutput | ForEach-Object { Write-Output $_ }
        throw "static analyzer failed or produced diagnostics: $analyzerExit"
    }
    Write-Output 'BOOTCHAIN_STATIC_ANALYZER result=PASS translation_units=2 diagnostics=0'

    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $liveRefusalOutput = @(
            & $clang -O2 @warnings @common `
                '-DTAS305_ENABLE_BOOTCHAIN_DISCOVERY=1' `
                -fsyntax-only $candidateSource 2>&1
        )
        $liveRefusalExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    $holdText = 'boot-chain live discovery HOLD: freeze same-boot inventory/alias binding and reviewed seccomp first'
    if ($liveRefusalExit -eq 0 -or
        -not ($liveRefusalOutput -join "`n").Contains($holdText)) {
        $liveRefusalOutput | ForEach-Object { Write-Output $_ }
        throw 'unguarded live build was not rejected by the source gate'
    }
    Write-Output 'BOOTCHAIN_LIVE_BUILD_GATE result=PASS action=compile_refused'

    $modelOutput = @(
        & powershell.exe -NoProfile -ExecutionPolicy Bypass `
            -File 'tools\test_bootchain_metadata_model.ps1' 2>&1
    )
    $modelExit = $LASTEXITCODE
    $modelOutput | ForEach-Object { Write-Output $_ }
    if ($modelExit -ne 0 -or -not ($modelOutput -match 'result=PASS')) {
        throw "metadata/alias model failed: $modelExit"
    }

    $hostStableBuild = Join-Path $buildRoot 'host_stable_build_path'
    $hostA = Build-HostHarnessSet (Join-Path $buildRoot 'host_A') `
        $hostStableBuild
    $hostB = Build-HostHarnessSet (Join-Path $buildRoot 'host_B') `
        $hostStableBuild
    foreach ($key in @('TestObject', 'PolicyObject', 'Executable')) {
        $hostHashA = (Get-FileHash -Algorithm SHA256 `
            -LiteralPath $hostA.$key).Hash
        $hostHashB = (Get-FileHash -Algorithm SHA256 `
            -LiteralPath $hostB.$key).Hash
        if ($hostHashA -ne $hostHashB) {
            throw "host /Brepro A/B mismatch: $key"
        }
    }
    $hostOutputA = @(& $hostA.Executable 2>&1)
    $hostExitA = $LASTEXITCODE
    $hostOutputB = @(& $hostB.Executable 2>&1)
    $hostExitB = $LASTEXITCODE
    $hostOutputA | ForEach-Object { Write-Output $_ }
    if ($hostExitA -ne 0 -or $hostExitB -ne 0 -or
        -not ($hostOutputA -match 'result=PASS') -or
        ($hostOutputA -join "`n") -ne ($hostOutputB -join "`n")) {
        throw 'production-linked lifecycle graph harness failed'
    }
    Write-Output 'BOOTCHAIN_HOST_BREPRO result=PASS artifacts=3 byte_identical=1 runs=2'
    $hostExe = $hostA.Executable

    $source = Get-Content -LiteralPath $candidateSource -Raw
    $discoverStart = $source.IndexOf(
        '__attribute__((noinline)) static int bootchain_discover_one')
    $discoverEnd = $source.IndexOf(
        'static void bootchain_run_discovery', $discoverStart)
    if ($discoverStart -lt 0 -or $discoverEnd -le $discoverStart) {
        throw 'cannot isolate bootchain_discover_one for source audit'
    }
    $discoverSource = $source.Substring(
        $discoverStart, $discoverEnd - $discoverStart)
    if (([regex]::Matches($source, '\bioctl\s*\(')).Count -ne 1 -or
        $source -notmatch 'ioctl\(fd,\s*BLKGETSIZE64,\s*&size\)') {
        throw 'source ioctl ledger is not exactly one BLKGETSIZE64 site'
    }
    if (([regex]::Matches(
            $source,
            'open\(target->direct,\s*O_RDONLY\s*\|\s*O_CLOEXEC\s*\|\s*O_NOFOLLOW\s*\|\s*O_NONBLOCK\)'
        )).Count -ne 1) {
        throw 'fixed block-device open site or flags changed'
    }
    if ($discoverSource -match '\b(write|pwrite|pwritev|writev|lseek|mmap|fwrite)\s*\(' -or
        $source -match '\b(pwrite|pwritev|writev|lseek|fwrite)\s*\(') {
        throw 'block discovery contains an alternate block data/write path'
    }
    if ($source -notmatch 'bootchain_require_unique_alias\(target,\s*&link_before,\s*direct\.st_rdev\)' -or
        $source -notmatch 'matches != 1U \|\| !selected_seen' -or
        $source -notmatch 'bootchain_same_directory_generation' -or
        $source -notmatch 'bootchain_same_symlink') {
        throw 'unique alias/generation race proof is missing'
    }
    if ($source -notmatch '#define BOOTCHAIN_DISCOVERY_TIMEOUT_SECONDS 15U' -or
        $source -notmatch '#define BOOTCHAIN_SAMPLE_SIZE 4096U' -or
        $source -notmatch '#define BOOTCHAIN_MAX_VBMETA_SIZE \(1024U \* 1024U\)' -or
        $source -notmatch 'readlinkat\(AT_FDCWD,\s*target->by_name') {
        throw 'timeout/sample/AVB/readlinkat bounds changed'
    }
    Write-Output 'BOOTCHAIN_SOURCE_LEDGER result=PASS block_partition_open=readonly ioctl=BLKGETSIZE64 pread_only=1 alias_generation_bound=1 timeout_s=15 sample_bytes=4096 max_vbmeta_bytes=1048576 raw_output=none'

    $fixtureUndefined = (& $llvmNm -u $setA.CandidateObject) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'llvm-nm candidate object failed' }
    if ($fixtureUndefined -match '(?m)\b(pwrite|pwritev|writev|lseek)$') {
        throw 'candidate object references a forbidden block-data API'
    }
    $fixtureIrText = Get-Content -LiteralPath $setA.FixtureIr -Raw
    if (([regex]::Matches(
            $fixtureIrText,
            '(?m)\b(?:call|invoke)\b[^\r\n]*@ioctl\('
        )).Count -ne 1) {
        throw 'optimized candidate IR ioctl count is not one'
    }
    if ($fixtureIrText -match
        '(?m)\b(?:call|invoke)\b[^\r\n]*@(pwrite|pwritev|writev|lseek)\(') {
        throw 'optimized candidate IR contains forbidden block-data API'
    }
    Write-Output 'BOOTCHAIN_IR_OBJECT_LEDGER result=PASS ioctl_calls=1 forbidden_block_api=0'

    $callgraph = Get-Content -LiteralPath $setA.CallgraphIr -Raw
    $liveBody = Get-IrFunctionBody $callgraph 'bootchain_live_discovery'
    $expectBody = Get-IrFunctionBody $callgraph `
        'bootchain_parent_policy_expect'
    $prepareOp5Body = Get-IrFunctionBody $callgraph `
        'prepare_tasksec_write_request'
    $sendOp5Body = Get-IrFunctionBody $callgraph `
        'broker_send_tasksec_write'
    $holderBody = Get-IrFunctionBody $callgraph 'bootchain_pin_holder_main'
    $startHolderBody = Get-IrFunctionBody $callgraph `
        'bootchain_start_pin_holder'
    $op5Calls = ([regex]::Matches(
        $liveBody, '@broker_send_tasksec_write\(')).Count
    $expectCalls = ([regex]::Matches(
        $liveBody, '@bootchain_parent_policy_expect\(')).Count
    $releaseCalls = ([regex]::Matches(
        $liveBody, '@release_pin_holder\(')).Count
    $holderPolicyCalls = ([regex]::Matches(
        $holderBody, '@tas305_bootchain_holder_policy_step\(')).Count
    if ($op5Calls -ne 1 -or
        $prepareOp5Body -notmatch 'store i16 5,' -or
        $sendOp5Body -notmatch 'icmp ne i32 [^,]+, 5' -or
        $expectCalls -lt 12 -or $releaseCalls -ne 3 -or
        $liveBody -notmatch '@bootchain_start_pin_holder\(' -or
        $liveBody -match '(?<!bootchain_)@start_pin_holder\(' -or
        ([regex]::Matches(
            $expectBody,
            '@tas305_bootchain_parent_policy_step\(')).Count -ne 1 -or
        $holderPolicyCalls -lt 5 -or
        $startHolderBody -notmatch '@bootchain_pin_holder_main\(') {
        throw 'production lifecycle call graph can bypass shared policy'
    }
    $policyIrText = Get-Content -LiteralPath $setA.PolicyIr -Raw
    if ($policyIrText -match
        '@(open|openat|write|pwrite|send|recv|ioctl|syscall|fork|kill)\(') {
        throw 'pure lifecycle policy IR contains an operating-system call'
    }
    Write-Output (('BOOTCHAIN_PRODUCTION_CALLGRAPH result=PASS op5_value=5 op5_calls={0} ' +
                   'parent_policy_edges={1} release_sites={2} ' +
                   'holder_policy_edges={3} bypass=0') -f
                  $op5Calls, $expectCalls, $releaseCalls, $holderPolicyCalls)

    $offlineStrings = & $llvmStrings $setA.OfflineElf
    if ($LASTEXITCODE -ne 0) { throw 'llvm-strings offline failed' }
    if ($offlineStrings | Select-String -SimpleMatch '/dev/block/') {
        throw 'offline artifact unexpectedly contains block-device paths'
    }
    $fixtureStrings = & $llvmStrings $setA.FixtureElf
    if ($LASTEXITCODE -ne 0) { throw 'llvm-strings fixture failed' }
    foreach ($marker in @(
        'BOOTCHAIN_METADATA_FIXTURE_ONLY', '/dev/block/by-name/boot',
        'BOOTCHAIN_META_RESULT', 'cleanup=task_exit_and_file_cred_pin'
    )) {
        if (-not ($fixtureStrings | Select-String -SimpleMatch $marker)) {
            throw "fixture artifact missing marker: $marker"
        }
    }
    Write-Output 'BOOTCHAIN_ARTIFACT_MARKERS result=PASS offline_block_paths=0 fixture_refuses_live=1'

    $readelfA = @(& $llvmReadelf -h -l $setA.FixtureElf 2>&1)
    if ($LASTEXITCODE -ne 0 -or $readelfA -match '\bRWE\b') {
        throw 'fixture ELF header/program-header audit failed'
    }
    Write-Utf8Lines (Join-Path $buildRoot 'fixture_readelf.txt') `
        @($readelfA | ForEach-Object { $_.ToString() })

    # Freeze the driver-resolved link command and the exact physical inputs
    # opened by LLD.  clang -M covers compilation only; this closes the CRT,
    # archive and implicit-linker-input gap.
    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $driverOutput = @(
            & $clang -### -static -pthread $setA.CandidateObject `
                $setA.TasksecObject $setA.PolicyObject `
                '-Wl,--build-id=none' -o $setA.FixtureElf 2>&1
        )
        $driverExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    if ($driverExit -ne 0 -or -not ($driverOutput -match 'ld\.lld')) {
        $driverOutput | ForEach-Object { Write-Output $_ }
        throw 'clang -### link-driver export failed'
    }
    $driverManifest = Join-Path $buildRoot 'clang_link_driver.txt'
    Write-Utf8Lines $driverManifest `
        @($driverOutput | ForEach-Object { $_.ToString() })

    $verboseElf = Join-Path $buildRoot `
        'bootchain_metadata_fixture_link_verbose_OFFLINE_DO_NOT_RUN'
    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $linkVerboseOutput = @(
            & $clang -static -pthread $setA.CandidateObject `
                $setA.TasksecObject $setA.PolicyObject `
                '-Wl,--build-id=none' '-Wl,--verbose' -o $verboseElf 2>&1
        )
        $linkVerboseExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    if ($linkVerboseExit -ne 0 -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $verboseElf).Hash -ne
            (Get-FileHash -Algorithm SHA256 `
                -LiteralPath $setA.FixtureElf).Hash) {
        $linkVerboseOutput | ForEach-Object { Write-Output $_ }
        throw 'LLD verbose relink failed or changed the fixture ELF'
    }
    $linkVerboseManifest = Join-Path $buildRoot `
        'lld_verbose_link_inputs.txt'
    Write-Utf8Lines $linkVerboseManifest `
        @($linkVerboseOutput | ForEach-Object { $_.ToString() })
    $linkInputs = New-Object `
        'System.Collections.Generic.Dictionary[string,string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in $linkVerboseOutput) {
        $text = $line.ToString().Trim()
        if ($text -notmatch '^ld\.lld:\s+(.+)$') { continue }
        $inputPath = $Matches[1] -replace '/', '\'
        if (-not [System.IO.Path]::IsPathRooted($inputPath)) {
            $inputPath = Join-Path $projectRoot $inputPath
        }
        $inputPath = [System.IO.Path]::GetFullPath($inputPath)
        if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) {
            throw "LLD verbose input missing: $inputPath"
        }
        $linkInputs[$inputPath] = $inputPath
    }
    $orderedLinkInputs = [string[]]$linkInputs.Keys
    [System.Array]::Sort(
        $orderedLinkInputs, [System.StringComparer]::OrdinalIgnoreCase)
    $linkInputLines = New-Object System.Collections.Generic.List[string]
    $linkInputLines.Add("kind`tsize_bytes`tsha256`tpath")
    $projectLinkPrefix = $projectRoot.TrimEnd('\') + '\'
    foreach ($path in $orderedLinkInputs) {
        $info = Get-Item -LiteralPath $path
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
        if ($path.StartsWith(
                $projectLinkPrefix,
                [System.StringComparison]::OrdinalIgnoreCase)) {
            $kind = 'project-object'
        } elseif ($info.Extension -eq '.a') {
            $kind = 'static-archive'
        } elseif ($info.Name -like 'crt*.o') {
            $kind = 'crt-object'
        } else {
            $kind = 'implicit-object'
        }
        $size = $info.Length.ToString(
            [System.Globalization.CultureInfo]::InvariantCulture)
        $linkInputLines.Add("$kind`t$size`t$hash`t$path")
    }
    $linkInputManifest = Join-Path $buildRoot `
        'complete_link_input_manifest.tsv'
    Write-Utf8Lines $linkInputManifest $linkInputLines.ToArray()
    foreach ($requiredPattern in @(
        'crtbegin_static\.o$', 'libc\.a$',
        'libclang_rt\.builtins-aarch64-android\.a$', 'libunwind\.a$',
        'crtend_android\.o$', 'bootchain_metadata_fixture\.o$',
        'tasksec_capture\.o$', 'bootchain_lifecycle_policy\.o$'
    )) {
        if (-not ($orderedLinkInputs -match $requiredPattern)) {
            throw "complete link input manifest omitted: $requiredPattern"
        }
    }
    Write-Output (('BOOTCHAIN_LINK_INPUT_CLOSURE result=PASS physical_inputs={0} ' +
                   'clang_driver=triple_hash linker_verbose=1 ' +
                   'relink_identical=1') -f $orderedLinkInputs.Count)

    # clang -M is the authority for the compile dependency closure.  Include
    # every system header in the all-dependency ledger and separately freeze
    # every project-local dependency used by all three linked translation
    # units.
    $dependencyOutput = @(
        & $clang -O2 @warnings @common @fixtureDefines -M `
            -MT bootchain_metadata_fixture.o $candidateSource `
            $tasksecSource $policySource 2>&1
    )
    if ($LASTEXITCODE -ne 0) {
        $dependencyOutput | ForEach-Object { Write-Output $_ }
        throw 'clang -M dependency export failed'
    }
    $dependencyRaw = Join-Path $buildRoot 'clang_M_dependency_closure.d'
    Write-Utf8Lines $dependencyRaw `
        @($dependencyOutput | ForEach-Object { $_.ToString() })
    $pwshDependencyDir = Join-Path $buildRoot 'dependency_pwsh'
    $winpsDependencyDir = Join-Path $buildRoot 'dependency_winps51'
    $pwshExport = @(& $pwsh -NoProfile -ExecutionPolicy Bypass `
        -File $dependencyExporter -RawDependencyPath $dependencyRaw `
        -ProjectRoot $projectRoot -OutputDirectory $pwshDependencyDir 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $pwshExport | ForEach-Object { Write-Output $_ }
        throw 'pwsh dependency manifest export failed'
    }
    $winpsExport = @(& $winps -NoProfile -ExecutionPolicy Bypass `
        -File $dependencyExporter -RawDependencyPath $dependencyRaw `
        -ProjectRoot $projectRoot -OutputDirectory $winpsDependencyDir 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $winpsExport | ForEach-Object { Write-Output $_ }
        throw 'Windows PowerShell dependency manifest export failed'
    }
    $pwshProjectManifest = Join-Path $pwshDependencyDir `
        'project_dependency_closure.sha256.tsv'
    $winpsProjectManifest = Join-Path $winpsDependencyDir `
        'project_dependency_closure.sha256.tsv'
    $pwshAllManifest = Join-Path $pwshDependencyDir `
        'all_compile_dependencies.sha256.tsv'
    $winpsAllManifest = Join-Path $winpsDependencyDir `
        'all_compile_dependencies.sha256.tsv'
    $pwshRuntimeManifest = Join-Path $pwshDependencyDir `
        'powershell_runtime.tsv'
    $winpsRuntimeManifest = Join-Path $winpsDependencyDir `
        'powershell_runtime.tsv'
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $pwshProjectManifest).Hash -ne
            (Get-FileHash -Algorithm SHA256 -LiteralPath $winpsProjectManifest).Hash -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $pwshAllManifest).Hash -ne
            (Get-FileHash -Algorithm SHA256 -LiteralPath $winpsAllManifest).Hash) {
        throw 'PowerShell engines produced different dependency manifests'
    }
    foreach ($runtimeManifest in @(
        $pwshRuntimeManifest, $winpsRuntimeManifest
    )) {
        $runtimeText = Get-Content -LiteralPath $runtimeManifest -Raw
        if ($runtimeText -notmatch '(?m)^PSVersion\t' -or
            $runtimeText -notmatch '(?m)^OriginalCulture\t' -or
            $runtimeText -notmatch '(?m)^EffectiveCulture\t' -or
            $runtimeText -notmatch 'StringComparer\.OrdinalIgnoreCase') {
            throw "PowerShell version/culture receipt incomplete: $runtimeManifest"
        }
    }
    $allDependencyManifest = Join-Path $buildRoot `
        'all_compile_dependencies.sha256.tsv'
    $projectDependencyManifest = Join-Path $buildRoot `
        'project_dependency_closure.sha256.tsv'
    Copy-Item -Force -LiteralPath $pwshAllManifest `
        -Destination $allDependencyManifest
    Copy-Item -Force -LiteralPath $pwshProjectManifest `
        -Destination $projectDependencyManifest

    $projectRelative = New-Object `
        'System.Collections.Generic.HashSet[string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in Get-Content -LiteralPath $projectDependencyManifest) {
        if ($line -notmatch '^[0-9A-F]{64}\t[0-9]+\t(.+)$') {
            throw "invalid project dependency manifest line: $line"
        }
        [void]$projectRelative.Add($Matches[1])
    }
    $requiredProjectDependencies = @(
        'diagnostics/bootchain_metadata_candidate.c',
        'diagnostics/scoped_sid_probe.c',
        'source/kbase_mmap_bridge.h', 'source/krw_broker.h',
        'source/target.h', 'source/tasksec_capture.c',
        'source/tasksec_capture.h', 'source/bootchain_lifecycle_policy.c',
        'source/bootchain_lifecycle_policy.h'
    )
    foreach ($required in $requiredProjectDependencies) {
        if (-not $projectRelative.Contains($required)) {
            throw "project dependency closure omitted: $required"
        }
    }
    $projectDependencyCount =
        (Get-Content -LiteralPath $projectDependencyManifest).Count
    $allDependencyCount =
        (Get-Content -LiteralPath $allDependencyManifest).Count
    Write-Output (('BOOTCHAIN_DEPENDENCY_CLOSURE result=PASS project_files={0} ' +
                   'all_files={1} required_files={2} source=clang_M ' +
                   'engines=pwsh+winps51 byte_identical=1 comparer=ordinal') -f
                  $projectDependencyCount, $allDependencyCount,
                  $requiredProjectDependencies.Count)

    $toolRecords = @(
        @{Name='aarch64-linux-android35-clang.cmd';Path=$clang},
        @{Name='clang.exe';Path=$clangExe},
        @{Name='ld.lld.exe';Path=$lld},
        @{Name='llvm-nm.exe';Path=$llvmNm},
        @{Name='llvm-readelf.exe';Path=$llvmReadelf},
        @{Name='llvm-strings.exe';Path=$llvmStrings},
        @{Name='host-cl.exe';Path=$hostCl},
        @{Name='host-link.exe';Path=$hostLink},
        @{Name='vcvars64.bat';Path=$vcvars},
        @{Name='pwsh.exe';Path=$pwsh},
        @{Name='powershell.exe';Path=$winps}
    )
    $toolLines = New-Object System.Collections.Generic.List[string]
    $toolLines.Add("name`tpath`tsha256`tversion")
    foreach ($record in $toolRecords) {
        $hash = (Get-FileHash -Algorithm SHA256 `
            -LiteralPath $record.Path).Hash
        if ($record.Name -like 'host-*' -or
            $record.Name -eq 'vcvars64.bat') {
            $version = (Get-Item -LiteralPath $record.Path).VersionInfo.FileVersion
            if (-not $version) { $version = 'environment-script' }
        } else {
            $version = Get-ToolVersionLine $record.Path
        }
        $version = $version -replace "`t", ' '
        $toolLines.Add("$($record.Name)`t$($record.Path)`t$hash`t$version")
    }
    $toolManifest = Join-Path $buildRoot 'toolchain_manifest.tsv'
    Write-Utf8Lines $toolManifest $toolLines.ToArray()
    Write-Output ('BOOTCHAIN_TOOLCHAIN_FREEZE result=PASS tools={0}' -f
                  $toolRecords.Count)

    Write-Output 'BOOTCHAIN_HASHES_PHASE12'
    Get-FileHash -Algorithm SHA256 -LiteralPath @(
        $candidateSource, (Join-Path $diagnosticsDir 'scoped_sid_probe.c'),
        $policySource, $policyHeader, $tasksecSource,
        (Join-Path $sourceDir 'tasksec_capture.h'),
        (Join-Path $sourceDir 'target.h'),
        (Join-Path $sourceDir 'krw_broker.h'),
        (Join-Path $sourceDir 'kbase_mmap_bridge.h'),
        $hostTestSource, $dependencyExporter,
        (Join-Path $projectRoot 'tools\test_bootchain_metadata_model.ps1'),
        (Join-Path $projectRoot 'build_bootchain_metadata_candidate.ps1'),
        $setA.OfflineElf, $setA.FixtureElf, $setA.CandidateObject,
        $setA.TasksecObject, $setA.PolicyObject, $setA.FixtureIr,
        $setA.CallgraphIr, $setA.PolicyIr,
        $setB.OfflineElf, $setB.FixtureElf, $setB.CandidateObject,
        $setB.TasksecObject, $setB.PolicyObject, $setB.FixtureIr,
        $setB.CallgraphIr, $setB.PolicyIr,
        $hostA.TestObject, $hostA.PolicyObject, $hostA.Executable,
        $hostB.TestObject, $hostB.PolicyObject, $hostB.Executable,
        $dependencyRaw, $pwshProjectManifest, $pwshAllManifest,
        $pwshRuntimeManifest, $winpsProjectManifest, $winpsAllManifest,
        $winpsRuntimeManifest, $projectDependencyManifest,
        $allDependencyManifest, $driverManifest, $linkVerboseManifest,
        $linkInputManifest, $verboseElf, $toolManifest
    )
} finally {
    Pop-Location
}
