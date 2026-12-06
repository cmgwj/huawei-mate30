$ErrorActionPreference = 'Stop'

$toolRoot = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin'
$clang = Join-Path $toolRoot 'aarch64-linux-android35-clang.cmd'
$llvmNm = Join-Path $toolRoot 'llvm-nm.exe'
$outDir = Join-Path $PSScriptRoot 'build'
$output = Join-Path $outDir 'tas305_current_boot_readonly_preflight'
$symbols = Join-Path $outDir 'tas305_current_boot_readonly_preflight.symbols.txt'

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$sources = @(
    'source\readonly_preflight_main.c'
    'source\final_chain.c'
    'source\globals.c'
    'source\perf_leak.c'
    'source\memstart_capture.c'
    'source\kbase_mmap_bridge.c'
    'source\kbase_page_access.c'
    'source\sid_leak.c'
    'source\ashmem_seed.c'
    'source\ashmem_bridge.c'
    'source\root_tail.c'
    'source\stack_capture.c'
    'source\taskcred_capture.c'
    'source\tasksec_capture.c'
    'source\w_reuse.c'
    'source\oq_staging.c'
    'source\krw_broker.c'
)

& $clang -static -O2 -Wall -Wextra -Werror -pthread `
    '-ffunction-sections' '-fdata-sections' '-Wl,--gc-sections' `
    '-Isource' $sources -o $output
if ($LASTEXITCODE -ne 0) {
    throw "NDK clang failed with exit code $LASTEXITCODE"
}

& $llvmNm --defined-only $output | Set-Content -LiteralPath $symbols -Encoding ascii
if ($LASTEXITCODE -ne 0) {
    throw "llvm-nm failed with exit code $LASTEXITCODE"
}

$forbidden = @(
    'tas305_final_chain_entry',
    'run_two_write_chain',
    'tas305_krw_broker_spawn',
    'root_tail_prepare',
    'root_tail_commit_uid',
    'install_fake_security'
)
$symbolText = Get-Content -Raw -LiteralPath $symbols
$present = @($forbidden | Where-Object { $symbolText -match ('(?m)\b' + [regex]::Escape($_) + '\r?$') })
if ($present.Count -ne 0) {
    throw ('read-only artifact retained forbidden mutation symbols: ' + ($present -join ', '))
}
if ($symbolText -notmatch '(?m)\btas305_final_chain_readonly_preflight\r?$') {
    throw 'read-only preflight entry was not retained'
}

$item = Get-Item -LiteralPath $output
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $output).Hash
[pscustomobject]@{
    Path = $item.FullName
    Length = $item.Length
    SHA256 = $hash
    ForbiddenSymbols = $present.Count
} | ConvertTo-Json -Compress
