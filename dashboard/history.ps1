function Add-WufwHistoryTick {
    param($Summary, $Alerts = @(), [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $script:WufwHistoryLastWriteOk = $false
    $mutex = [Threading.Mutex]::new($false, 'Local\wufw-history-write')
    $held = $false
    try {
        try { $held = $mutex.WaitOne(2000) }
        catch [Threading.AbandonedMutexException] { $held = $true }
        if (-not $held) { return }
        if (-not (Test-Path -LiteralPath $script:HistoryDir)) {
            try { [void](New-Item -ItemType Directory -Path $script:HistoryDir -Force -ErrorAction Stop) } catch { return }
        }
        $file = Join-Path $script:HistoryDir ($Now.ToString('yyyy-MM-dd') + '.jsonl')
        $tick = [ordered]@{
            t      = $Now.ToString('o')
            total  = [int]$Summary.Total
            allow  = [int]$Summary.Allowed
            drop   = [int]$Summary.Dropped
            'in'   = [int]$Summary.In.Total
            out    = [int]$Summary.Out.Total
            noise  = [int]$Summary.Noise
            lost   = [int]$Summary.Lost
            alerts = @($Alerts)
            topSources = @(
                foreach ($r in @($Summary.TopSources | Select-Object -First 10)) {
                    [ordered]@{ key = "$($r.Key)"; total = [int]$r.Total; drop = [int]$r.Dropped }
                }
            )
            topPorts = @(
                foreach ($r in @($Summary.TopPorts | Select-Object -First 10)) {
                    [ordered]@{ port = "$($r.Key)"; total = [int]$r.Total; drop = [int]$r.Dropped }
                }
            )
        }
        $line = ($tick | ConvertTo-Json -Compress -Depth 4)
        try {
            [IO.File]::AppendAllText($file, $line + "`n", [Text.UTF8Encoding]::new($false))
            $script:WufwHistoryLastWriteOk = $true
        } catch { $script:WufwHistoryLastWriteOk = $false }
    }
    finally {
        if ($held) { try { [void]$mutex.ReleaseMutex() } catch { } }
        $mutex.Dispose()
    }
}

function Get-WufwHistory {
    param([string]$Range = '24h')
    if (-not (Test-Path -LiteralPath $script:HistoryDir)) {
        return [ordered]@{ buckets = @(); topSources = @(); topPorts = @(); range = $Range }
    }

    $now = [DateTimeOffset]::UtcNow
    $days = switch ($Range) { '24h' { 1 } '7d' { 7 } '30d' { 30 } default { 1 } }
    $start = $now.AddDays(-$days)
    # Os arquivos são nomeados pela data UTC. Comparar contra $start.Date
    # (DateTime sem Kind) fazia o PowerShell reinterpretá-lo no fuso local: em
    # UTC-3 o arquivo do primeiro dia da faixa era sempre descartado inteiro.
    $startDay = [DateTimeOffset]::new($start.UtcDateTime.Date, [TimeSpan]::Zero)
    $raw = New-Object System.Collections.ArrayList

    foreach ($file in @(Get-ChildItem -LiteralPath $script:HistoryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)) {
        try {
            $fileDay = [DateTime]::ParseExact($file.BaseName, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $fileDate = [DateTimeOffset]::new($fileDay, [TimeSpan]::Zero)
        } catch { continue }
        if ($fileDate -lt $startDay) { continue }
        foreach ($line in @(Get-Content -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $obj = $line | ConvertFrom-Json
                $ts = [DateTimeOffset]::Parse(
                    "$($obj.t)",
                    [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::RoundtripKind
                )
                if ($ts -lt $start) { continue }
                [void]$raw.Add($obj)
            } catch { }
        }
    }

    # 24h: ticks crus; 7d: buckets de 1h; 30d: buckets de 1 dia.
    $bucketSeconds = switch ($Range) {
        '24h' { 0 }
        '7d'  { 3600 }
        '30d' { 86400 }
        default { 0 }
    }

    $buckets = New-Object System.Collections.ArrayList
    if ($bucketSeconds -le 0) {
        foreach ($e in $raw) { [void]$buckets.Add($e) }
    }
    else {
        $map = [ordered]@{}
        foreach ($e in $raw) {
            try {
                $ts = [DateTimeOffset]::Parse(
                    "$($e.t)",
                    [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::RoundtripKind
                )
            } catch { continue }
            $epoch = [int64]([Math]::Floor($ts.ToUnixTimeSeconds() / $bucketSeconds) * $bucketSeconds)
            $key = "$epoch"
            if (-not $map.Contains($key)) {
                $map[$key] = [ordered]@{
                    t       = ([DateTimeOffset]::FromUnixTimeSeconds($epoch)).ToString('o')
                    total   = 0; allow = 0; drop = 0
                    'in'    = 0; out = 0; noise = 0; lost = 0
                    samples = 0
                }
            }
            $b = $map[$key]
            $b.total += [int]$e.total
            $b.allow += [int]$e.allow
            $b.drop  += [int]$e.drop
            $b.'in'  += [int]$e.'in'
            $b.out   += [int]$e.out
            $b.noise += [int]$e.noise
            $b.lost  += [int]$e.lost
            $b.samples++
        }
        foreach ($k in @($map.Keys)) { [void]$buckets.Add($map[$k]) }
    }

    $srcMap = @{}; $portMap = @{}
    foreach ($e in $raw) {
        foreach ($s in @($e.topSources)) {
            $k = "$($s.key)"
            if (-not $k) { continue }
            if (-not $srcMap.ContainsKey($k)) { $srcMap[$k] = @{ key = $k; total = 0; drop = 0 } }
            $srcMap[$k].total += [int]$s.total
            $srcMap[$k].drop  += [int]$s.drop
        }
        foreach ($p in @($e.topPorts)) {
            $k = "$($p.port)"
            if (-not $k) { continue }
            if (-not $portMap.ContainsKey($k)) { $portMap[$k] = @{ port = $k; total = 0; drop = 0 } }
            $portMap[$k].total += [int]$p.total
            $portMap[$k].drop  += [int]$p.drop
        }
    }

    $topSources = @(
        $srcMap.Values | Sort-Object @{ Expression = { $_.total }; Descending = $true } | Select-Object -First 20
    )
    $topPorts = @(
        $portMap.Values | Sort-Object @{ Expression = { $_.total }; Descending = $true } | Select-Object -First 20
    )

    # Linha do tempo de eventos de segurança. Os alertas já eram gravados em
    # cada tick, mas nunca eram lidos de volta: no painel viviam ~2min e
    # sumiam. Quem defende a máquina e saiu para uma reunião não tinha como
    # saber que houve varredura. Ticks consecutivos repetem o MESMO alerta
    # enquanto o ataque dura, então colapsamos por (tipo, origem, porta) num
    # evento com início, fim e pico de evidência — dez linhas idênticas seriam
    # ruído e ainda esconderiam por quanto tempo o ataque durou.
    $eventos = New-Object System.Collections.ArrayList
    $abertos = @{}
    foreach ($e in $raw) {
        $quando = $null
        try {
            $quando = [DateTimeOffset]::Parse("$($e.t)", [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::RoundtripKind)
        } catch { continue }
        foreach ($a in @($e.alerts)) {
            $tipo = "$($a.Type)";   if (-not $tipo)   { $tipo = "$($a.type)" }
            $origem = "$($a.Source)"; if (-not $origem) { $origem = "$($a.source)" }
            if (-not $tipo -and -not $origem) { continue }
            $porta = "$($a.Port)";  if (-not $porta)  { $porta = "$($a.port)" }
            $texto = "$($a.Text)";  if (-not $texto)  { $texto = "$($a.text)" }
            $evid = 0
            try { $evid = [int]$(if ($null -ne $a.Evidence) { $a.Evidence } else { $a.evidence }) } catch { }
            $chave = "$tipo|$origem|$porta"
            $continua = $false
            if ($abertos.ContainsKey($chave)) {
                $cur = $abertos[$chave]
                try {
                    $ultimo = [DateTimeOffset]::Parse("$($cur.last)", [Globalization.CultureInfo]::InvariantCulture,
                        [Globalization.DateTimeStyles]::RoundtripKind)
                    # O tick é gravado a cada minuto. Uma lacuna maior que dois
                    # ticks representa outro incidente, não um ataque contínuo.
                    $continua = ($quando - $ultimo).TotalSeconds -le 120
                } catch { $continua = $false }
            }
            if ($continua) {
                $cur = $abertos[$chave]
                $cur.last = $quando.ToString('o')
                $cur.ticks = [int]$cur.ticks + 1
                if ($evid -gt [int]$cur.peakEvidence) { $cur.peakEvidence = $evid }
                if ($texto) { $cur.text = $texto }
            }
            else {
                $novo = [ordered]@{
                    kind = $tipo; source = $origem; port = $porta; text = $texto
                    first = $quando.ToString('o'); last = $quando.ToString('o')
                    ticks = 1; peakEvidence = $evid
                }
                $abertos[$chave] = $novo
                [void]$eventos.Add($novo)
            }
        }
    }
    $timeline = @($eventos | Sort-Object @{ Expression = { "$($_.last)" }; Descending = $true })

    return [ordered]@{
        buckets    = @($buckets.ToArray())
        topSources = @($topSources)
        topPorts   = @($topPorts)
        alerts     = @($timeline)
        alertCount = @($timeline).Count
        range      = $Range
    }
}

function Remove-WufwHistoryOld {
    param([int]$KeepDays = 30)
    if (-not (Test-Path -LiteralPath $script:HistoryDir)) { return }
    # Os arquivos são diários. Comparar meia-noite com o instante exato do
    # cutoff apagava o arquivo de fronteira inteiro e perdia as horas ainda
    # pertencentes à janela de 30 dias.
    $cutoffDay = [DateTimeOffset]::new(
        [DateTimeOffset]::UtcNow.AddDays(-$KeepDays).UtcDateTime.Date,
        [TimeSpan]::Zero
    )
    foreach ($file in @(Get-ChildItem -LiteralPath $script:HistoryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue)) {
        try {
            $fileDay = [DateTime]::ParseExact($file.BaseName, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $fileDate = [DateTimeOffset]::new($fileDay, [TimeSpan]::Zero)
            if ($fileDate -lt $cutoffDay) { Remove-Item -LiteralPath $file.FullName -Force }
        } catch { }
    }
}
