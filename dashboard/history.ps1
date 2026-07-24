function Add-WufwHistoryTick {
    param($Summary, $Alerts = @(), [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not (Test-Path -LiteralPath $script:HistoryDir)) {
        try { [void](New-Item -ItemType Directory -Path $script:HistoryDir -Force) } catch { return }
    }
    $file = Join-Path $script:HistoryDir ($Now.ToString('yyyy-MM-dd') + '.jsonl')
    $tick = [ordered]@{
        t     = $Now.ToString('o')
        total = [int]$Summary.Total
        allow = [int]$Summary.Allowed
        drop  = [int]$Summary.Dropped
        'in'  = [int]$Summary.In.Total
        out   = [int]$Summary.Out.Total
        noise = [int]$Summary.Noise
        lost  = [int]$Summary.Lost
        alerts = @($Alerts)
    }
    $line = ($tick | ConvertTo-Json -Compress -Depth 3)
    try { [IO.File]::AppendAllText($file, $line + "`n", [Text.UTF8Encoding]::new($false)) } catch { }
}

function Get-WufwHistory {
    param([string]$Range = '24h')
    if (-not (Test-Path -LiteralPath $script:HistoryDir)) { return @() }
    $now = [DateTimeOffset]::UtcNow
    $days = switch ($Range) { '24h' { 1 } '7d' { 7 } '30d' { 30 } default { 1 } }
    $start = $now.AddDays(-$days)
    $entries = New-Object System.Collections.ArrayList
    foreach ($file in @(Get-ChildItem -LiteralPath $script:HistoryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $fileDate = [DateTimeOffset]::ParseExact($file.BaseName, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        if ($fileDate -lt $start.Date) { continue }
        foreach ($line in @(Get-Content -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try { [void]$entries.Add(($line | ConvertFrom-Json)) } catch { }
        }
    }
    return @($entries.ToArray())
}

function Remove-WufwHistoryOld {
    param([int]$KeepDays = 30)
    if (-not (Test-Path -LiteralPath $script:HistoryDir)) { return }
    $cutoff = [DateTimeOffset]::UtcNow.AddDays(-$KeepDays)
    foreach ($file in @(Get-ChildItem -LiteralPath $script:HistoryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue)) {
        try {
            $fileDate = [DateTimeOffset]::ParseExact($file.BaseName, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            if ($fileDate -lt $cutoff) { Remove-Item -LiteralPath $file.FullName -Force }
        } catch { }
    }
}
