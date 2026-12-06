#requires -Version 5.1
[CmdletBinding()]
param([string]$CaptureTo = '', [string]$CapturePage = 'RootPage')

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$toolRoot = $PSScriptRoot

function Show-StartupFailure([string]$Message) {
    [void][Windows.MessageBox]::Show($Message, '设备工具箱', 'OK', 'Error')
}

try {
    $dataFile = Join-Path $toolRoot 'ToolboxDesktop.Data.ps1'
    . $dataFile
    $reader = [Xml.XmlReader]::Create((Join-Path $toolRoot 'ToolboxDesktop.xaml'))
    try { $window = [Windows.Markup.XamlReader]::Load($reader) }
    finally { $reader.Dispose() }
    $artPath = Join-Path $toolRoot 'ToolboxDesktop.Hero.jpg'
    if ([IO.File]::Exists($artPath)) {
        $image = [Windows.Media.Imaging.BitmapImage]::new([uri]$artPath)
        $brush = [Windows.Media.ImageBrush]::new($image)
        $brush.Stretch = 'UniformToFill'
        $window.FindName('DeviceArtwork').Background = $brush
    }
} catch {
    Show-StartupFailure ("无法打开界面。" + [Environment]::NewLine + $_.Exception.Message)
    return
}

$ui = @{}
@(
    'PageScroll','DeviceNav','LogsNav','ServiceNav','RootNav','DevicePage','LogsPage','ServicePage','RootPage',
    'RefreshDevice','DeviceTitle','DeviceMessage','DeviceTimestamp','SideStatus','StatusDot',
    'VendorValue','AndroidValue','BatteryValue','SerialValue',
    'LogList','EmptyLogs','LogsCount','RefreshLogs','OpenLog','LogFeedback',
    'OpenHiSuite','CheckHiSuite','ServiceStatus'
) | ForEach-Object { $ui[$_] = $window.FindName($_) }
. (Join-Path $toolRoot 'ToolboxDesktop.Root.ps1')

function Update-DeviceView($Device) {
    $statusLabels = @{
        Connected = '已连接'; None = '未检测到设备'; Unauthorized = '等待授权'
        Offline = '设备离线'; Multiple = '检测到多台设备'; Error = '读取失败'
    }
    $label = $statusLabels[[string]$Device.State]
    if (-not $label) { $label = '读取失败' }
    $ui.SideStatus.Text = $label
    $ui.DeviceTimestamp.Text = ''
    $ui.DeviceTitle.Text = $label
    $ui.DeviceMessage.Text = [string]$Device.Message
    $ui.RefreshDevice.Content = '重新读取'
    $ui.StatusDot.Fill = '#8491A2'
    if ($Device.State -eq 'Connected') {
        $ui.DeviceTimestamp.Text = '读取于 ' + (Get-Date -Format 'HH:mm:ss')
        $ui.StatusDot.Fill = '#26734F'
        if ($Device.Model) { $ui.DeviceTitle.Text = $Device.Model }
    } elseif ($Device.State -ne 'None') {
        $ui.StatusDot.Fill = '#9D6414'
    }
    foreach ($field in 'Vendor','Android','Battery','Serial') {
        $value = [string]$Device.$field
        if (-not $value -or $Device.State -ne 'Connected') { $value = '—' }
        $control = $ui[$field + 'Value']
        $control.Text = $value
        $control.ToolTip = $value
    }
}

function Show-DeviceError {
    Update-DeviceView ([pscustomobject]@{ State = 'Error'; Message = '读取设备信息失败，请检查 USB 连接后重试。' })
}

$session = @{ Worker = $null; Pending = $null }
$poll = New-Object Windows.Threading.DispatcherTimer
$poll.Interval = [TimeSpan]::FromMilliseconds(120)
$poll.Add_Tick({
    if (-not $session.Pending -or -not $session.Pending.IsCompleted) { return }
    $poll.Stop()
    try {
        $result = $session.Worker.EndInvoke($session.Pending)
        if ($result.Count -ne 1 -or -not $result[0].State) { throw '设备未返回状态。' }
        Update-DeviceView $result[0]
    } catch {
        Show-DeviceError
    } finally {
        $session.Worker.Dispose()
        $session.Worker = $null
        $session.Pending = $null
        $ui.RefreshDevice.IsEnabled = $true
    }
})

$ui.RefreshDevice.Add_Click({
    if ($session.Worker) { return }
    $ui.RefreshDevice.IsEnabled = $false
    Update-DeviceView ([pscustomobject]@{ State = 'None'; Message = '正在通过 USB 连接读取设备信息…' })
    $ui.DeviceTitle.Text = '正在读取设备'
    $ui.SideStatus.Text = '正在读取'
    $ui.RefreshDevice.Content = '读取中…'
    try {
        $session.Worker = [PowerShell]::Create()
        $query = {
            param($DataFile, $ToolRoot)
            $ErrorActionPreference = 'Stop'
            . $DataFile
            Get-ToolboxDevice -Root $ToolRoot
        }
        [void]$session.Worker.AddScript($query.ToString()).AddArgument($dataFile).AddArgument($toolRoot)
        $session.Pending = $session.Worker.BeginInvoke()
        $poll.Start()
    } catch {
        if ($session.Worker) { $session.Worker.Dispose() }
        $session.Worker = $null
        $session.Pending = $null
        Show-DeviceError
        $ui.RefreshDevice.IsEnabled = $true
    }
})

function Update-LogList {
    $previous = $ui.LogList.SelectedItem.Path
    $ui.LogList.Items.Clear()
    $ui.LogFeedback.Text = ''
    $ui.EmptyLogs.Text = '此目录中还没有运行日志。'
    try {
        foreach ($file in (Get-ToolboxLogs -Root $toolRoot)) {
            $size = if ($file.Length -lt 1024) { '{0} B' -f $file.Length }
                    elseif ($file.Length -lt 1MB) { '{0:N1} KB' -f ($file.Length / 1KB) }
                    else { '{0:N1} MB' -f ($file.Length / 1MB) }
            $item = [pscustomobject]@{
                Name = $file.Name; Path = $file.FullName
                Modified = $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); Size = $size
            }
            [void]$ui.LogList.Items.Add($item)
            if ($item.Path -eq $previous) { $ui.LogList.SelectedItem = $item }
        }
    } catch { $ui.EmptyLogs.Text = '无法读取日志目录，请检查文件访问权限。' }
    $count = $ui.LogList.Items.Count
    $ui.LogsCount.Text = "共 $count 份本地日志"
    $ui.EmptyLogs.Visibility = if ($count) { 'Collapsed' } else { 'Visible' }
    if ($count -and $null -eq $ui.LogList.SelectedItem) { $ui.LogList.SelectedIndex = 0 }
    $ui.OpenLog.IsEnabled = $null -ne $ui.LogList.SelectedItem
}

function Open-SelectedLog {
    $item = $ui.LogList.SelectedItem
    if (-not $item) { return }
    try {
        $file = Get-ToolboxLogs -Root $toolRoot | Where-Object FullName -eq $item.Path | Select-Object -First 1
        if (-not $file) { Update-LogList; $ui.LogFeedback.Text = '该日志已移走，列表已刷新。'; return }
        $notepad = Join-Path ([Environment]::SystemDirectory) 'notepad.exe'
        Start-Process -FilePath $notepad -ArgumentList ('"{0}"' -f $file.FullName)
        $ui.LogFeedback.Text = ''
    } catch { $ui.LogFeedback.Text = '无法打开日志，请检查文件访问权限。' }
}

function Update-ServiceView {
    try { $location = Find-ToolboxHiSuite } catch { $location = $null }
    $ui.OpenHiSuite.IsEnabled = [bool]$location
    $ui.ServiceStatus.Text = if ($location) { '已找到本机安装的 HiSuite。' }
                             else { '未找到 HiSuite。安装华为手机助手后可重新检测。' }
}

function Show-Page([string]$Name) {
    foreach ($page in 'DevicePage','LogsPage','ServicePage','RootPage') {
        $ui[$page].Visibility = if ($page -eq $Name) { 'Visible' } else { 'Collapsed' }
    }
    $ui.PageScroll.ScrollToHome()
    if ($Name -eq 'LogsPage') { Update-LogList }
    if ($Name -eq 'ServicePage') { Update-ServiceView }
}

$ui.DeviceNav.Add_Checked({ Show-Page 'DevicePage' })
$ui.LogsNav.Add_Checked({ Show-Page 'LogsPage' })
$ui.ServiceNav.Add_Checked({ Show-Page 'ServicePage' })
$ui.RootNav.Add_Checked({ Show-Page 'RootPage' })
$ui.RefreshLogs.Add_Click({ Update-LogList })
$ui.LogList.Add_SelectionChanged({ $ui.OpenLog.IsEnabled = $null -ne $ui.LogList.SelectedItem })
$ui.LogList.Add_MouseDoubleClick({
    param($sender, $eventArgs)
    if ([Windows.Controls.ItemsControl]::ContainerFromElement($sender, $eventArgs.OriginalSource)) { Open-SelectedLog }
})
$ui.OpenLog.Add_Click({ Open-SelectedLog })
$ui.CheckHiSuite.Add_Click({ Update-ServiceView })
$ui.OpenHiSuite.Add_Click({
    try {
        $location = Find-ToolboxHiSuite
        if (-not $location) { Update-ServiceView; return }
        Start-Process -FilePath $location
        $ui.ServiceStatus.Text = '已请求打开 HiSuite。'
    } catch { $ui.ServiceStatus.Text = '无法启动 HiSuite，请检查本机安装。' }
})

# ---- 界面预览：把当前页面渲染成 PNG（不显示窗口，便于截图/自检）------------
if ($CaptureTo) {
    try {
        $navMap = @{ DevicePage = 'DeviceNav'; LogsPage = 'LogsNav'; ServicePage = 'ServiceNav'; RootPage = 'RootNav' }
        $navName = $navMap[$CapturePage]
        if ($navName -and $window.FindName($navName)) { $window.FindName($navName).IsChecked = $true }
        $content = $window.Content
        $window.Content = $null
        $w = 1180; $h = 800
        $host1 = New-Object Windows.Controls.Border
        $host1.Child = $content
        $host1.Width = $w; $host1.Height = $h
        $host1.Measure([Windows.Size]::new($w, $h))
        $host1.Arrange([Windows.Rect]::new(0, 0, $w, $h))
        $host1.UpdateLayout()
        $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap([int]$w, [int]$h, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
        $rtb.Render($host1)
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $stream = [IO.File]::Create($CaptureTo)
        try { $enc.Save($stream) } finally { $stream.Close() }
        Write-Host ('已渲染界面预览：' + $CaptureTo)
    } catch { Write-Host ('界面预览失败：' + $_.Exception.Message) }
    return
}

$area = [Windows.SystemParameters]::WorkArea
$window.MinWidth = [Math]::Min($window.MinWidth, $area.Width)
$window.MinHeight = [Math]::Min($window.MinHeight, $area.Height)
$window.Width = [Math]::Min($window.Width, $area.Width)
$window.Height = [Math]::Min($window.Height, $area.Height)
try { [void]$window.ShowDialog() }
finally {
    $poll.Stop()
    if ($session.Worker) {
        try { $session.Worker.Stop() } finally { $session.Worker.Dispose() }
    }
}
