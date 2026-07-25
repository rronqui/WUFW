$script:WufwNotifiedAlerts = @{}
$script:WufwNotifyIcon = $null

function Get-WufwAlertConfig {
    if (Test-Path -LiteralPath $script:AlertsPath) {
        try {
            $raw = Get-Content -LiteralPath $script:AlertsPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($raw)) { return (ConvertTo-WufwHashtable (ConvertFrom-Json $raw)) }
        } catch { }
    }
    return [ordered]@{
        version = 1
        notifications = [ordered]@{ portscan = $true; bruteforce = $true; newExternalSource = $false }
        quietHours = [ordered]@{ start = '23:00'; end = '07:00' }
    }
}

function Set-WufwAlertConfig {
    param($Config)
    Initialize-WufwStore
    $tmp = "$($script:AlertsPath).$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($tmp, ($Config | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmp -Destination $script:AlertsPath -Force -ErrorAction Stop
    } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue } }
    Protect-WufwStoreAcl
}

function Test-WufwInQuietHours {
    param($Config, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $start = [TimeSpan]::Parse($Config.quietHours.start)
    $end = [TimeSpan]::Parse($Config.quietHours.end)
    # quietHours é hora de parede do usuário ('23:00'-'07:00'). Comparar em UTC
    # deslocava a janela silenciosa pelo fuso (em UTC-3, silenciava 20h-04h).
    $current = $Now.ToLocalTime().TimeOfDay
    if ($start -le $end) { return ($current -ge $start -and $current -lt $end) }
    return ($current -ge $start -or $current -lt $end)
}

# Cooldown de 5 min por alerta; entradas mais velhas que isto não influenciam
# mais nenhuma decisão e são podadas — em host exposto o mapa cresceria sem
# limite (uma chave por origem atacante, para sempre).
$script:WufwNotifiedRetention = [TimeSpan]::FromMinutes(30)

function Remove-WufwStaleNotifiedAlerts {
    param([DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $script:WufwNotifiedAlerts -or $script:WufwNotifiedAlerts.Count -eq 0) { return }
    $cutoff = $Now - $script:WufwNotifiedRetention
    foreach ($key in @($script:WufwNotifiedAlerts.Keys)) {
        $stale = $true
        try { $stale = ([DateTimeOffset]$script:WufwNotifiedAlerts[$key]) -lt $cutoff } catch { $stale = $true }
        if ($stale) { [void]$script:WufwNotifiedAlerts.Remove($key) }
    }
}

function Test-WufwShouldNotify {
    param($Alert, $Config, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $type = "$($Alert.Type)"
    # Alerts usam 'newsource'; a config persiste 'newExternalSource'.
    $configKey = if ($type -eq 'newsource') { 'newExternalSource' } else { $type }
    if ($Config.notifications -and $Config.notifications.Contains($configKey) -and -not [bool]$Config.notifications[$configKey]) { return $false }
    if (Test-WufwInQuietHours -Config $Config -Now $Now) { return $false }
    Remove-WufwStaleNotifiedAlerts -Now $Now
    $key = "$type|$($Alert.Source)"
    if ($script:WufwNotifiedAlerts.ContainsKey($key)) {
        $last = [DateTimeOffset]$script:WufwNotifiedAlerts[$key]
        if (($Now - $last).TotalMinutes -lt 5) { return $false }
    }
    $script:WufwNotifiedAlerts[$key] = $Now.ToString('o')
    return $true
}

function Send-WufwToastNotification {
    param([string]$Title, [string]$Message, [string]$Severity = 'warning')
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        if (-not $script:WufwNotifyIcon) {
            $script:WufwNotifyIcon = New-Object System.Windows.Forms.NotifyIcon
            $script:WufwNotifyIcon.Visible = $true
        }
        $script:WufwNotifyIcon.Icon = if ($Severity -eq 'critical') { [System.Drawing.SystemIcons]::Error } elseif ($Severity -eq 'warning') { [System.Drawing.SystemIcons]::Warning } else { [System.Drawing.SystemIcons]::Information }
        $script:WufwNotifyIcon.BalloonTipTitle = $Title
        $script:WufwNotifyIcon.BalloonTipText = $Message
        $script:WufwNotifyIcon.ShowBalloonTip(10000)
    } catch { }
}

function Test-WufwAlertNotifications {
    param($Alerts)
    $config = Get-WufwAlertConfig
    foreach ($alert in @($Alerts)) {
        if (Test-WufwShouldNotify -Alert $alert -Config $config) {
            Send-WufwToastNotification -Title "WUFW: $($alert.Type)" -Message "$($alert.Text)" -Severity $(if ($alert.Type -eq 'portscan') { 'critical' } else { 'warning' })
        }
    }
}
