$ErrorActionPreference = 'Stop'

$clang = '<NDK_ROOT>\android-ndk-tools\android-ndk-r30\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang.cmd'
$outDir = Join-Path $PSScriptRoot 'build'
$output = Join-Path $outDir 'tas305_ghostlock_device_candidate_NOT_TESTED'

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$sources = @(
    'source\device_candidate_main.c'
    'source\final_chain.c'
    'source\krw_broker.c'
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
)

& $clang -static -O2 -Wall -Wextra -Werror -pthread '-Isource' $sources -o $output
if ($LASTEXITCODE -ne 0) {
    throw "NDK clang failed with exit code $LASTEXITCODE"
}

Write-Output $output
