# ToolboxDesktop.Root.ps1 — 把 GhostRootLib 的功能接到 WPF 桌面界面上
#
# 由 ToolboxDesktop.ps1 在加载完 XAML、建立 $ui 之后 dot-source 进来。
# 依赖主脚本作用域里的：$window / $ui / $toolRoot
#
# 设计：
#   - 每个按钮把动作丢给独立 Runspace 执行，UI 不卡；
#   - 执行期间的日志写进线程安全队列，DispatcherTimer 每 150ms 排空到 RootLog；
#   - 动作结束自动恢复按钮；任何异常都落到日志里，不会弹崩。

$rootUi = @{}
@('RootCheck', 'RootRun', 'RootManager', 'RootMT', 'RootStatus', 'RootRollback',
  'RootHiSuite', 'RootLocal', 'RootClear', 'RootLog') | ForEach-Object {
    $rootUi[$_] = $window.FindName($_)
}

$rootQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
$rootSession = @{ Worker = $null; Pending = $null }

$rootDrain = New-Object Windows.Threading.DispatcherTimer
$rootDrain.Interval = [TimeSpan]::FromMilliseconds(150)
$rootDrain.Add_Tick({
    $line = ''
    $added = $false
    while ($rootQueue.TryDequeue([ref]$line)) {
        if ($null -ne $rootUi.RootLog) { $rootUi.RootLog.AppendText($line + "`r`n") }
        $added = $true
    }
    if ($added -and $null -ne $rootUi.RootLog) { $rootUi.RootLog.ScrollToEnd() }
})
$rootDrain.Start()

$rootPoll = New-Object Windows.Threading.DispatcherTimer
$rootPoll.Interval = [TimeSpan]::FromMilliseconds(200)
$rootPoll.Add_Tick({
    if (-not $rootSession.Pending -or -not $rootSession.Pending.IsCompleted) { return }
    $rootPoll.Stop()
    try { [void]$rootSession.Worker.EndInvoke($rootSession.Pending) } catch { }
    finally {
        $rootSession.Worker.Dispose()
        $rootSession.Worker = $null
        $rootSession.Pending = $null
        foreach ($name in 'RootCheck', 'RootRun', 'RootManager', 'RootMT', 'RootStatus',
                          'RootRollback', 'RootHiSuite', 'RootLocal') {
            $rootUi[$name].IsEnabled = $true
        }
    }
})

function Start-RootAction([string]$Name) {
    if ($rootSession.Worker) { $rootQueue.Enqueue('已有操作在进行中，请等它结束。'); return }
    foreach ($name in 'RootCheck', 'RootRun', 'RootManager', 'RootMT', 'RootStatus',
                      'RootRollback', 'RootHiSuite', 'RootLocal') {
        $rootUi[$name].IsEnabled = $false
    }
    $rootQueue.Enqueue('—— 开始：' + $Name + ' ——')
    $worker = [PowerShell]::Create()
    $sb = $worker.AddScript({
        param($ToolRoot, $PayloadDir, $SessionDir, $Queue, $Action)
        $ErrorActionPreference = 'Stop'
        . (Join-Path $ToolRoot 'GhostRootLib.ps1')
        $say = { param($line) $Queue.Enqueue([string]$line) }
        Initialize-GhostRoot -PayloadDir $PayloadDir -SessionDir $SessionDir -Say $say | Out-Null
        try {
            switch ($Action) {
                'check'       { Step-Check | Out-Null }
                'root'        { Step-Root }
                'manager'     { Step-InstallManager }
                'mt'          { Step-InstallMT }
                'status'      { Step-Status | Out-Null }
                'rollback'    { Step-Rollback }
                'sysfix'      { Step-SystemFix }
                'localrepair' { Step-LocalRepair }
            }
            $Queue.Enqueue('—— 结束：' + $Action + ' ——')
        } catch { $Queue.Enqueue('操作失败：' + $_.Exception.Message) }
    })
    [void]$sb.AddArgument($toolRoot)
    [void]$sb.AddArgument((Join-Path $toolRoot 'payload'))
    [void]$sb.AddArgument((Join-Path $toolRoot 'logs'))
    [void]$sb.AddArgument($rootQueue)
    [void]$sb.AddArgument($Name)

    $rootSession.Worker = $worker
    try { $rootSession.Pending = $worker.BeginInvoke() }
    catch {
        $rootQueue.Enqueue('无法启动后台任务：' + $_.Exception.Message)
        $worker.Dispose()
        $rootSession.Worker = $null
        $rootSession.Pending = $null
    }
    $rootPoll.Start()
}

$rootUi.RootCheck.Add_Click({ Start-RootAction 'check' })
$rootUi.RootRun.Add_Click({ Start-RootAction 'root' })
$rootUi.RootManager.Add_Click({ Start-RootAction 'manager' })
$rootUi.RootMT.Add_Click({ Start-RootAction 'mt' })
$rootUi.RootStatus.Add_Click({ Start-RootAction 'status' })
$rootUi.RootRollback.Add_Click({ Start-RootAction 'rollback' })
$rootUi.RootHiSuite.Add_Click({ Start-RootAction 'sysfix' })
$rootUi.RootLocal.Add_Click({ Start-RootAction 'localrepair' })
$rootUi.RootClear.Add_Click({ $rootUi.RootLog.Clear() })

$rootQueue.Enqueue('Root 面板就绪：① 检查设备 → ② 一键 Root → ③ / ④ 装管理器。')
