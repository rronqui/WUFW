#requires -Version 7.2
<#
.SYNOPSIS
    Modulo do Dashboard WUFW — servidor HTTP/WebSocket nativo.
.DESCRIPTION
    Implementa o servidor HTTP (HttpListener) e WebSocket para o dashboard
    web do WUFW. Dot-sourced por wufw.ps1 quando --dashboard e usado.
    Zero dependencias externas: usa .NET HttpListener e WebSocket nativo.
#>

# ---------------------------------------------------------------------------
# HELPERS PUROS (testaveis sem servidor)
# ---------------------------------------------------------------------------

function Get-WufwSecurityHeaders {
    <#
    .SYNOPSIS
        Retorna hashtable com headers de seguranca HTTP para todas as respostas.
    .OUTPUTS
        [hashtable] Headers de seguranca.
    #>
    return @{
        # Alpine.js (build padrão) avalia x-data/x-show via Function() — exige 'unsafe-eval'.
        # Dashboard é localhost-only; sem isso a UI carrega CSS mas fica sem reatividade.
        'Content-Security-Policy'   = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://localhost:*"
        'X-Content-Type-Options'    = 'nosniff'
        'X-Frame-Options'           = 'DENY'
        'Referrer-Policy'           = 'no-referrer'
        'Cache-Control'             = 'no-store'
    }
}

function Get-WufwMimeType {
    <#
    .SYNOPSIS
        Retorna o MIME type correspondente a extensao do arquivo.
    .PARAMETER FileName
        Nome do arquivo (ex.: 'index.html').
    .OUTPUTS
        [string] MIME type.
    #>
    param([string]$FileName)
    $ext = [IO.Path]::GetExtension($FileName).ToLowerInvariant()
    $mimeMap = @{
        '.html' = 'text/html'
        '.htm'  = 'text/html'
        '.js'   = 'application/javascript'
        '.mjs'  = 'application/javascript'
        '.css'  = 'text/css'
        '.json' = 'application/json'
        '.svg'  = 'image/svg+xml'
        '.png'  = 'image/png'
        '.jpg'  = 'image/jpeg'
        '.jpeg' = 'image/jpeg'
        '.gif'  = 'image/gif'
        '.ico'  = 'image/x-icon'
        '.woff' = 'font/woff'
        '.woff2'= 'font/woff2'
        '.ttf'  = 'font/ttf'
        '.map'  = 'application/json'
    }
    if ($mimeMap.ContainsKey($ext)) { return $mimeMap[$ext] }
    return 'application/octet-stream'
}

function New-WufwDashboardShared {
    <#
    .SYNOPSIS
        Cria o hashtable sincronizado de estado compartilhado do dashboard.
    .OUTPUTS
        [hashtable] Estado compartilhado thread-safe.
    #>
    $clientStore = [hashtable]::Synchronized(@{})
    return [hashtable]::Synchronized(@{
        Buffer        = [Collections.Generic.List[object]]::new()
        BufferCap     = 50000
        Reader        = $null
        Summary       = $null
        Alerts        = @()
        State         = $null
        Window        = 60
        Paused        = $false
        DropsOnly     = $false
        AllowsOnly    = $false
        ShowNoise     = $false
        RuntimeFilter = $null
        Mode          = 'flows'
        KnownSources  = @{}
        Session       = @{ Started = (Get-Date); Total = 0; Allowed = 0; Dropped = 0; Lost = 0 }
        Clients       = $clientStore
        LogAccessible = $true
        HistoryPaused = $false
        Elevated      = $false
        # Fonte de telemetria resolvida no arranque. O painel fixava 'file', e
        # o pfirewall.log não carrega o executável — por isso a aba Apps nascia
        # desabilitada e todo fluxo era um IP anônimo. Numa estação, a pergunta
        # é qual PROGRAMA falou, não qual IP.
        Source        = 'file'
        SourceReason  = $null
        EtwFlags      = $null
        ContextLine   = $null
        BlindSpots    = @()
        _sparkBuffer  = [Collections.Generic.List[int]]::new()
        _lastContext  = $null
        _lastBlind    = $null
        _histAccum    = [Collections.Generic.List[object]]::new()
        _histLastFlush = $null
        _postLast      = $null
        _beaconLast    = $null
        Beacons        = @()
        _histDay      = $null
        AdvisorJobs    = [hashtable]::Synchronized(@{})
        AdvisorRequestTimes = [Collections.Generic.List[DateTimeOffset]]::new()
    })
}

function Set-WufwDashboardViewState {
    <#
    .SYNOPSIS
        Valida e aplica preferências de visualização a um cliente ou ao estado padrão.
    #>
    param($Target, $InputObject)

    $window = [int]$Target.Window
    $paused = [bool]$Target.Paused
    $dropsOnly = [bool]$Target.DropsOnly
    $allowsOnly = [bool]$Target.AllowsOnly
    $showNoise = [bool]$Target.ShowNoise
    $mode = "$($Target.Mode)"
    $filter = $Target.RuntimeFilter

    if ($null -ne $InputObject.window) {
        $parsedWindow = 0
        if ($InputObject.window -is [string] -or
            -not [int]::TryParse("$($InputObject.window)", [ref]$parsedWindow) -or
            $parsedWindow -lt 5 -or $parsedWindow -gt 86400) {
            throw [ArgumentException]::new('window precisa ser um inteiro entre 5 e 86400 segundos.')
        }
        $window = $parsedWindow
    }
    foreach ($field in @('paused', 'dropsOnly', 'allowsOnly', 'showNoise')) {
        if ($null -eq $InputObject.$field) { continue }
        if ($InputObject.$field -isnot [bool]) { throw [ArgumentException]::new("$field precisa ser booleano.") }
        switch ($field) {
            'paused'    { $paused = [bool]$InputObject.$field }
            'dropsOnly' { $dropsOnly = [bool]$InputObject.$field }
            'allowsOnly'{ $allowsOnly = [bool]$InputObject.$field }
            'showNoise' { $showNoise = [bool]$InputObject.$field }
        }
    }
    if ($dropsOnly -and $allowsOnly) { throw [ArgumentException]::new('dropsOnly e allowsOnly não podem ser ativados juntos.') }
    if ($null -ne $InputObject.mode) {
        $candidateMode = "$($InputObject.mode)".ToLowerInvariant()
        if ($candidateMode -notin @('flows','sources','destinations','ports','protocols','apps')) {
            throw [ArgumentException]::new("modo de visualização inválido: '$candidateMode'.")
        }
        $mode = $candidateMode
    }
    if ($InputObject.PSObject.Properties['filter']) {
        if ($null -eq $InputObject.filter -or [string]::IsNullOrWhiteSpace("$($InputObject.filter)")) {
            $filter = $null
        }
        else {
            $filter = "$($InputObject.filter)"
            if ($filter.Length -gt 2048) { throw [ArgumentException]::new('filtro de visualização excede 2048 caracteres.') }
        }
    }

    $Target.Window = $window
    $Target.Paused = $paused
    $Target.DropsOnly = $dropsOnly
    $Target.AllowsOnly = $allowsOnly
    $Target.ShowNoise = $showNoise
    $Target.Mode = $mode
    $Target.RuntimeFilter = $filter
}

function ConvertTo-WufwDashboardRow {
    <#
    .SYNOPSIS
        Normaliza uma linha de Get-WufwLogSummary para o contrato lowercase do frontend.
    #>
    param($Row)
    if ($null -eq $Row) { return $null }
    $get = {
        param($o, [string[]]$Names)
        foreach ($n in $Names) {
            if ($o -is [hashtable] -or $o -is [System.Collections.Specialized.OrderedDictionary]) {
                if ($o.Contains($n)) { return $o[$n] }
                # case-insensitive fallback
                foreach ($k in @($o.Keys)) { if ("$k" -ieq $n) { return $o[$k] } }
            }
            else {
                $p = $o.PSObject.Properties[$n]
                if ($p) { return $p.Value }
            }
        }
        return $null
    }
    $key = & $get $Row @('Key','key')
    $total = [int](& $get $Row @('Total','total'))
    $allowed = [int](& $get $Row @('Allowed','allowed','allow'))
    $dropped = [int](& $get $Row @('Dropped','dropped','drop'))
    $src = & $get $Row @('Src','src','Source','source')
    $dst = & $get $Row @('Dst','dst','Destination','destination')
    $port = & $get $Row @('Port','port')
    $proto = & $get $Row @('Proto','proto','Protocol','protocol')
    # Conjunto real de protocolos da porta ('TCP+UDP'); só existe nas linhas
    # da visão de portas. Sem isto o rótulo afirmava um protocolo só.
    $protos = & $get $Row @('Protos','protos')
    $dir = & $get $Row @('Dir','dir','Direction','direction')
    $service = & $get $Row @('Service','service')
    $class = & $get $Row @('Class','class')
    $app = & $get $Row @('App','app','Application','application')
    $first = & $get $Row @('First','first')
    $last = & $get $Row @('Last','last')
    $ratio = if ($total -gt 0) { [Math]::Round(($dropped / [double]$total), 4) } else { $null }
    return [ordered]@{
        key     = if ($null -ne $key) { "$key" } else { $null }
        total   = $total
        allowed = $allowed
        allow   = $allowed
        dropped = $dropped
        drop    = $dropped
        ratio   = $ratio
        src     = if ($null -ne $src) { "$src" } else { $null }
        dst     = if ($null -ne $dst) { "$dst" } else { $null }
        port    = if ($null -ne $port) { "$port" } else { $null }
        proto   = if ($null -ne $proto) { "$proto" } else { $null }
        protos  = if ($null -ne $protos) { "$protos" } else { $null }
        dir     = if ($null -ne $dir) { "$dir" } else { $null }
        service = if ($null -ne $service) { "$service" } else { $null }
        class   = if ($null -ne $class) { "$class" } else { $null }
        app     = if ($null -ne $app) { "$app" } else { $null }
        first   = if ($first) { try { ([DateTimeOffset]$first).ToString('o') } catch { "$first" } } else { $null }
        last    = if ($last) { try { ([DateTimeOffset]$last).ToString('o') } catch { "$last" } } else { $null }
    }
}

function ConvertTo-WufwDashboardRows {
    param($Rows)
    return @(foreach ($r in @($Rows)) { ConvertTo-WufwDashboardRow $r })
}

function ConvertTo-WufwDashboardTemporary {
    <#
    .SYNOPSIS
        Lista as regras temporarias no contrato do frontend (id/expiresAt/remainingSeconds).
    #>
    param($State, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $out = @()
    if (-not $State -or -not $State.rules) { return $out }
    foreach ($r in @($State.rules)) {
        $exp = "$($r.expiresAt)"
        if (-not $exp) { continue }
        $remaining = $null
        try {
            $at = [DateTimeOffset]::Parse($exp, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::RoundtripKind)
            $remaining = [int][Math]::Max(0, [Math]::Floor(($at - $Now).TotalSeconds))
        } catch { $remaining = $null }
        $out += [ordered]@{
            id               = "$($r.id)"
            expiresAt        = $exp
            remainingSeconds = $remaining
            text             = $(try { ConvertTo-WufwRuleString $r } catch { '' })
        }
    }
    return $out
}

function New-WufwWsTrafficMessage {
    <#
    .SYNOPSIS
        Monta a mensagem JSON tipada 'traffic' para envio via WebSocket.
    .PARAMETER Summary
        Hashtable com os dados do Get-WufwLogSummary.
    .PARAMETER Sparkline
        Array de inteiros para o sparkline (ultimos N ticks).
    .PARAMETER EffectiveSeconds
        Segundos efetivos da janela de calculo.
    .OUTPUTS
        [string] JSON serializado pronto para envio WS.
    #>
    param(
        [hashtable]$Summary,
        [int[]]$Sparkline = @(),
        [double]$EffectiveSeconds = 60,
        $Beacons = @(),
        [bool]$CapHit = $false,
        [bool]$HistoryPaused = $false
    )

    $total   = [int]$Summary.Total
    $allowed = [int]$Summary.Allowed
    $dropped = [int]$Summary.Dropped
    $noise   = [int]$Summary.Noise
    $lost    = [int]$Summary.Lost
    $inTotal = if ($Summary.In -is [hashtable]) { [int]$Summary.In.Total } else { [int]$Summary.In }
    $outTotal = if ($Summary.Out -is [hashtable]) { [int]$Summary.Out.Total } else { [int]$Summary.Out }

    $rate = if ($EffectiveSeconds -gt 0) { [Math]::Round($total / $EffectiveSeconds, 2) } else { 0 }
    $dropRate = if ($EffectiveSeconds -gt 0) { [Math]::Round($dropped / $EffectiveSeconds, 2) } else { 0 }

    # Idade do último evento: sem isso o badge "há Ns" do painel nunca aparece.
    $lastEventAge = $null
    if ($Summary.LastTime) {
        try { $lastEventAge = [int][Math]::Max(0, ((Get-Date) - [datetime]$Summary.LastTime).TotalSeconds) } catch { $lastEventAge = $null }
    }

    $data = [ordered]@{
        total      = $total
        allow      = $allowed
        drop       = $dropped
        'in'       = $inTotal
        out        = $outTotal
        noise      = $noise
        lost       = $lost
        rate       = $rate
        dropRate   = $dropRate
        topFlows   = @(ConvertTo-WufwDashboardRows $Summary.TopFlows)
        topSources = @(ConvertTo-WufwDashboardRows $Summary.TopSources)
        topDestinations = @(ConvertTo-WufwDashboardRows $Summary.TopDestinations)
        topPorts   = @(ConvertTo-WufwDashboardRows $Summary.TopPorts)
        topProtocols = @(ConvertTo-WufwDashboardRows $Summary.TopProtocols)
        topApps    = @(ConvertTo-WufwDashboardRows $Summary.TopApps)
        flowCount  = [int]$Summary.FlowCount
        otherFlows = [int]$Summary.OtherFlows
        # Quantas linhas ficaram fora do corte em CADA visão. Antes só fluxos
        # tinha esse contador: nas outras visões, linhas sumiam em silêncio.
        otherSources = [int]$Summary.OtherSources
        otherDestinations = [int]$Summary.OtherDestinations
        otherPorts = [int]$Summary.OtherPorts
        otherProtocols = [int]$Summary.OtherProtocols
        otherApps  = [int]$Summary.OtherApps
        noPortCount = [int]$Summary.NoPortCount
        lastEventAge = $lastEventAge
        capHit     = $CapHit
        historyPaused = $HistoryPaused
        sparkline  = @($Sparkline)
        # Cadência regular de saída: calculada sobre o buffer da sessão, não
        # sobre a janela — um beacon de 60s precisa de minutos para revelar-se.
        beacons    = @($Beacons)
    }

    $msg = [ordered]@{
        type = 'traffic'
        ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
        data = $data
    }
    return ($msg | ConvertTo-Json -Depth 10 -Compress)
}

# ---------------------------------------------------------------------------
# WEBSOCKET — CLIENT MANAGEMENT
# ---------------------------------------------------------------------------

function Add-WufwWsClient {
    <#
    .SYNOPSIS
        Adiciona um WebSocket client a lista de clientes conectados.
    .PARAMETER Context
        O HttpListenerContext do request de upgrade.
    .PARAMETER Shared
        O hashtable sincronizado compartilhado.
    #>
    param($Context, $Shared)
    try {
        # PowerShell coage $null -> "" em parâmetros [string]; .NET rejeita
        # subProtocol vazio. [NullString]::Value passa null real ao overload.
        $wsContext = $Context.AcceptWebSocketAsync([NullString]::Value).GetAwaiter().GetResult()
        $recvBuf = [byte[]]::new(8192)
        $socket = $wsContext.WebSocket
        $client = [ordered]@{
            Socket    = $socket
            Connected = [DateTimeOffset]::UtcNow
            Id        = [guid]::NewGuid().ToString('N').Substring(0, 8)
            RecvBuffer = $recvBuf
            RecvTask  = $null
            RecvCarry = [Text.StringBuilder]::new()
            LastSeen  = [DateTimeOffset]::UtcNow
            Window        = [int]$Shared.Window
            Paused        = $false
            DropsOnly     = $false
            AllowsOnly    = $false
            ShowNoise     = [bool]$Shared.ShowNoise
            RuntimeFilter = $null
            Mode           = "$($Shared.Mode)"
            Source         = "$($Shared.Source)"
        }
        # Receive assíncrono: o loop principal do servidor faz o poll.
        $client.RecvTask = $socket.ReceiveAsync(
            [ArraySegment[byte]]::new($recvBuf),
            [System.Threading.CancellationToken]::None
        )
        $Shared.Clients[$client.Id] = $client
        return $client
    }
    catch {
        Write-WufwConsole "  WebSocket upgrade falhou: $($_.Exception.Message)" 'Yellow'
        return $null
    }
}

function Receive-WufwWsClients {
    <#
    .SYNOPSIS
        Faz poll não-bloqueante dos receives pendentes de todos os clientes WS.
    #>
    param($Shared, [string]$AiEndpoint = $null)
    foreach ($client in @($Shared.Clients.Values)) {
        if (-not $client.RecvTask) { continue }
        if (([DateTimeOffset]::UtcNow - [DateTimeOffset]$client.LastSeen).TotalSeconds -gt 75) {
            try { $client.Socket.Abort() } catch { }
            [void]$Shared.Clients.Remove($client.Id)
            continue
        }
        if (-not $client.RecvTask.IsCompleted) { continue }
        try {
            if ($client.RecvTask.IsFaulted -or $client.RecvTask.IsCanceled) {
                throw "receive faulted"
            }
            $result = $client.RecvTask.Result
            if ($result.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close -or
                $client.Socket.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
                $cts = $null
                try {
                    $cts = [System.Threading.CancellationTokenSource]::new($script:WufwWsSendTimeoutMs)
                    [void]$client.Socket.CloseAsync(
                        [System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure,
                        '',
                        $cts.Token
                    ).GetAwaiter().GetResult()
                }
                catch { try { $client.Socket.Abort() } catch { } }
                finally { if ($cts) { $cts.Dispose() } }
                [void]$Shared.Clients.Remove($client.Id)
                continue
            }
            if ($result.Count -gt 0) {
                $client.LastSeen = [DateTimeOffset]::UtcNow
                [void]$client.RecvCarry.Append([Text.Encoding]::UTF8.GetString($client.RecvBuffer, 0, $result.Count))
                if ($client.RecvCarry.Length -gt 65536) {
                    throw 'mensagem WebSocket excede o limite de 64 KiB.'
                }
            }
            if ($result.EndOfMessage) {
                $raw = $client.RecvCarry.ToString()
                [void]$client.RecvCarry.Clear()
                if (-not [string]::IsNullOrWhiteSpace($raw)) {
                    Invoke-WufwWsHandleMessage -Client $client -Raw $raw -Shared $Shared -AiEndpoint $AiEndpoint
                }
            }
            if ($client.Socket.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                $client.RecvTask = $client.Socket.ReceiveAsync(
                    [ArraySegment[byte]]::new($client.RecvBuffer),
                    [System.Threading.CancellationToken]::None
                )
            }
            else {
                [void]$Shared.Clients.Remove($client.Id)
            }
        }
        catch {
            try { [void]$Shared.Clients.Remove($client.Id) } catch { }
        }
    }
}

# O loop do servidor é único: um send bloqueante contra um cliente que parou de
# drenar o socket (aba congelada, TCP window cheia) travaria HTTP, WS e coletor
# para sempre. Todo envio tem prazo; ao estourar, o socket é abortado.
$script:WufwWsSendTimeoutMs = 250
$script:WufwWsMaxClients = 8

function Send-WufwWsMessage {
    <#
    .SYNOPSIS
        Envia uma mensagem JSON para um unico cliente WebSocket.
    .PARAMETER Client
        Hashtable do cliente (com .Socket).
    .PARAMETER Message
        String JSON a enviar.
    #>
    param($Client, [string]$Message)
    if ($Client.Socket.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return }
    $cts = $null
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Message)
        $segment = [ArraySegment[byte]]::new($bytes)
        $cts = [System.Threading.CancellationTokenSource]::new($script:WufwWsSendTimeoutMs)
        [void]$Client.Socket.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    }
    catch {
        # Cliente desconectado ou travado — aborta e deixa o proximo tick remover
        try { $Client.Socket.Abort() } catch { }
    }
    finally { if ($cts) { $cts.Dispose() } }
}

function Send-WufwWsBroadcast {
    <#
    .SYNOPSIS
        Envia uma mensagem JSON para todos os clientes WebSocket conectados.
    .PARAMETER Shared
        O hashtable sincronizado compartilhado.
    .PARAMETER Message
        String JSON a enviar.
    #>
    param($Shared, [string]$Message)
    $dead = @()
    $clients = @($Shared.Clients.Clone().Values)  # snapshot para iteracao segura
    $bytes = [Text.Encoding]::UTF8.GetBytes($Message)
    foreach ($client in $clients) {
        $cts = $null
        try {
            if ($client.Socket.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                $segment = [ArraySegment[byte]]::new($bytes)
                $cts = [System.Threading.CancellationTokenSource]::new($script:WufwWsSendTimeoutMs)
                [void]$client.Socket.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
            }
            else { $dead += $client }
        }
        catch {
            try { $client.Socket.Abort() } catch { }
            $dead += $client
        }
        finally { if ($cts) { $cts.Dispose() } }
    }
    foreach ($d in $dead) {
        try { [void]$Shared.Clients.Remove($d.Id) } catch { }
    }
}

$script:WufwAdvisorWorkerMaxConcurrent = 2
$script:WufwAdvisorWorkerMaxPerMinute = 10
$script:WufwAdvisorWorkerTimeoutSeconds = 65
$script:WufwAdvisorSnapshotMaxEntries = 5000

function New-WufwAdvisorResponseData {
    param($Result, [string]$ErrorMessage = $null)

    if ($ErrorMessage) {
        return [ordered]@{
            text = "Erro ao processar: $ErrorMessage"
            commands = @()
            tables = @()
            severity = 'error'
            source = 'expert'
            fallbackReason = $ErrorMessage.Substring(0, [Math]::Min(200, $ErrorMessage.Length))
            contextTools = @()
            contextPrivacy = $null
        }
    }

    return [ordered]@{
        text = $(if ($Result -and -not [string]::IsNullOrWhiteSpace("$($Result.text)")) {
            "$($Result.text)"
        } else {
            'Consultor nao disponivel no momento.'
        })
        commands = @($Result.commands | Where-Object {
            $_ -is [string] -and -not [string]::IsNullOrWhiteSpace("$_")
        })
        tables = @($Result.tables | Where-Object { $null -ne $_ })
        severity = $(if ($Result.severity) { "$($Result.severity)" } else { 'info' })
        source = $(if ($Result.source) { "$($Result.source)" } else { 'expert' })
        fallbackReason = $(if ($Result.fallbackReason) {
            "$($Result.fallbackReason)".Substring(0, [Math]::Min(200, "$($Result.fallbackReason)".Length))
        } else { $null })
        contextTools = @($Result.contextTools | Where-Object {
            "$_" -match '^[a-z][a-z0-9_]{0,63}$'
        } | Select-Object -First 12)
        contextPrivacy = $(if ($Result.contextPrivacy) { "$($Result.contextPrivacy)" } else { $null })
    }
}

function Get-WufwAdvisorSharedSnapshot {
    param($Shared)

    $allEntries = @()
    try { $allEntries = @($Shared.Buffer.ToArray()) } catch { $allEntries = @($Shared.Buffer) }
    $start = [Math]::Max(0, $allEntries.Count - $script:WufwAdvisorSnapshotMaxEntries)
    $entries = @()
    if ($allEntries.Count -gt 0) {
        $entries = @($allEntries[$start..($allEntries.Count - 1)])
    }
    return [ordered]@{
        source        = "$($Shared.Source)"
        sourceReason  = "$($Shared.SourceReason)"
        etwFlags      = $Shared.EtwFlags
        elevated      = [bool]$Shared.Elevated
        logAccessible = [bool]$Shared.LogAccessible
        historyPaused = [bool]$Shared.HistoryPaused
        blindSpots    = @($Shared.BlindSpots)
        alerts        = @($Shared.Alerts)
        beacons       = @($Shared.Beacons)
        entries       = $entries
    }
}

function Start-WufwAdvisorJob {
    param(
        [string]$Message,
        $Shared,
        [string]$AiEndpoint = $null,
        [ValidateSet('ws','http')][string]$Transport,
        [string]$ClientId = $null,
        $HttpResponse = $null
    )

    if ([string]::IsNullOrWhiteSpace($Message) -or $Message.Length -gt 4096) {
        throw [ArgumentException]::new('a pergunta precisa ter entre 1 e 4096 caracteres.')
    }

    $now = [DateTimeOffset]::UtcNow
    for ($i = $Shared.AdvisorRequestTimes.Count - 1; $i -ge 0; $i--) {
        if ($Shared.AdvisorRequestTimes[$i] -lt $now.AddMinutes(-1)) {
            $Shared.AdvisorRequestTimes.RemoveAt($i)
        }
    }
    $sameClientPending = $false
    if ($Transport -eq 'ws' -and $ClientId) {
        $sameClientPending = @($Shared.AdvisorJobs.Values | Where-Object {
            $_.Transport -eq 'ws' -and $_.ClientId -eq $ClientId
        }).Count -gt 0
    }
    if ($sameClientPending) {
        return [ordered]@{
            Started = $false
            StatusCode = 429
            Data = New-WufwAdvisorResponseData -ErrorMessage 'já existe uma consulta em andamento neste cliente.'
        }
    }
    if ($Shared.AdvisorJobs.Count -ge $script:WufwAdvisorWorkerMaxConcurrent) {
        return [ordered]@{
            Started = $false
            StatusCode = 429
            Data = New-WufwAdvisorResponseData -ErrorMessage 'limite de consultas simultâneas atingido; aguarde uma resposta.'
        }
    }
    if ($Shared.AdvisorRequestTimes.Count -ge $script:WufwAdvisorWorkerMaxPerMinute) {
        return [ordered]@{
            Started = $false
            StatusCode = 429
            Data = New-WufwAdvisorResponseData -ErrorMessage 'limite de 10 consultas por minuto atingido.'
        }
    }

    $requestData = [ordered]@{
        message = $Message
        aiEndpoint = $AiEndpoint
        offline = $false
        shared = Get-WufwAdvisorSharedSnapshot -Shared $Shared
    }
    $payload = ConvertTo-Json -InputObject $requestData -Depth 30 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($payload) -gt (8 * 1024 * 1024)) {
        throw [IO.InvalidDataException]::new('contexto do consultor excede o limite interno de 8 MiB.')
    }

    $pwshPath = [Environment]::ProcessPath
    if ([string]::IsNullOrWhiteSpace($pwshPath)) {
        $pwshPath = (Get-Process -Id $PID).Path
    }
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $pwshPath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $utf8NoBom = [Text.UTF8Encoding]::new($false)
    $startInfo.StandardInputEncoding = $utf8NoBom
    $startInfo.StandardOutputEncoding = $utf8NoBom
    $startInfo.StandardErrorEncoding = $utf8NoBom
    [void]$startInfo.ArgumentList.Add('-NoLogo')
    [void]$startInfo.ArgumentList.Add('-NoProfile')
    [void]$startInfo.ArgumentList.Add('-ExecutionPolicy')
    [void]$startInfo.ArgumentList.Add('Bypass')
    [void]$startInfo.ArgumentList.Add('-File')
    [void]$startInfo.ArgumentList.Add($script:ScriptPath)
    [void]$startInfo.ArgumentList.Add('internal')
    [void]$startInfo.ArgumentList.Add('advisor-worker')

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) { throw 'não foi possível iniciar o processo do consultor.' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($payload)
        $process.StandardInput.Close()

        $jobId = [guid]::NewGuid().ToString('N')
        $Shared.AdvisorJobs[$jobId] = [ordered]@{
            Id = $jobId
            Process = $process
            StdoutTask = $stdoutTask
            StderrTask = $stderrTask
            StartedAt = $now
            Transport = $Transport
            ClientId = $ClientId
            Response = $HttpResponse
        }
        [void]$Shared.AdvisorRequestTimes.Add($now)
        return [ordered]@{ Started = $true; Id = $jobId }
    }
    catch {
        try {
            if (-not $process.HasExited) { $process.Kill($true) }
        } catch { }
        try { $process.Dispose() } catch { }
        throw
    }
}

function Complete-WufwAdvisorJobs {
    param($Shared)

    foreach ($job in @($Shared.AdvisorJobs.Values)) {
        $timedOut = (([DateTimeOffset]::UtcNow - [DateTimeOffset]$job.StartedAt).TotalSeconds -gt
            $script:WufwAdvisorWorkerTimeoutSeconds)
        $finished = $false
        try { $finished = $job.Process.HasExited } catch { $finished = $true }
        if (-not $finished -and -not $timedOut) { continue }

        $data = $null
        try {
            if ($timedOut) {
                try { $job.Process.Kill($true) } catch { }
                throw [TimeoutException]::new("tempo total do consultor excedeu $($script:WufwAdvisorWorkerTimeoutSeconds)s.")
            }
            $stdout = $job.StdoutTask.GetAwaiter().GetResult()
            $stderr = $job.StderrTask.GetAwaiter().GetResult()
            if ([string]::IsNullOrWhiteSpace($stdout)) {
                throw "processo do consultor não retornou JSON$(if ($stderr) { ": $stderr" } else { '.' })"
            }
            $worker = $stdout | ConvertFrom-Json -Depth 40 -ErrorAction Stop
            if (-not $worker.ok) {
                throw $(if ($worker.error) { "$($worker.error)" } else { 'falha interna do consultor.' })
            }
            $data = New-WufwAdvisorResponseData -Result $worker.result
        }
        catch {
            $data = New-WufwAdvisorResponseData -ErrorMessage "$($_.Exception.Message)"
        }

        try {
            if ($job.Transport -eq 'ws') {
                $client = $Shared.Clients[$job.ClientId]
                if ($client) {
                    $message = [ordered]@{
                        type = 'advisor-response'
                        ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                        data = $data
                    }
                    Send-WufwWsMessage $client ($message | ConvertTo-Json -Depth 8 -Compress)
                }
            }
            elseif ($job.Response) {
                Send-WufwJsonResponse $job.Response ($data | ConvertTo-Json -Depth 8 -Compress)
                try { $job.Response.OutputStream.Close() } catch { }
            }
        }
        catch { }
        finally {
            if ($job.Transport -eq 'http' -and $job.Response) {
                try { $job.Response.OutputStream.Close() } catch { }
            }
            try { $job.Process.Dispose() } catch { }
            [void]$Shared.AdvisorJobs.Remove($job.Id)
        }
    }
}

function Stop-WufwAdvisorJobs {
    param($Shared)
    foreach ($job in @($Shared.AdvisorJobs.Values)) {
        try {
            if (-not $job.Process.HasExited) { $job.Process.Kill($true) }
        } catch { }
        try {
            if ($job.Response) { $job.Response.OutputStream.Close() }
        } catch { }
        try { $job.Process.Dispose() } catch { }
    }
    $Shared.AdvisorJobs.Clear()
}

function Invoke-WufwWsHandleMessage {
    <#
    .SYNOPSIS
        Processa uma mensagem recebida do cliente WebSocket.
    .PARAMETER Client
        Hashtable do cliente.
    .PARAMETER Raw
        String JSON recebida.
    .PARAMETER Shared
        Estado compartilhado.
    .PARAMETER AiEndpoint
        Endpoint IA (opcional).
    #>
    param($Client, [string]$Raw, $Shared, [string]$AiEndpoint = $null)
    try {
        $msg = $Raw | ConvertFrom-Json
        $msgType = "$($msg.type)"
        switch ($msgType) {
            'ping' {
                Send-WufwWsMessage $Client ([ordered]@{ type = 'pong'; ts = ([DateTimeOffset]::UtcNow.ToString('o')) } | ConvertTo-Json -Compress)
            }
            'subscribe' {
                Send-WufwWsMessage $Client ([ordered]@{ type = 'subscribed'; ts = ([DateTimeOffset]::UtcNow.ToString('o')); panels = @($msg.panels) } | ConvertTo-Json -Compress)
            }
            'view' {
                # Preferências pertencem à conexão. Compartilhá-las fazia uma
                # segunda aba pausar/filtrar silenciosamente a primeira.
                Set-WufwDashboardViewState -Target $Client -InputObject $msg
            }
            'detail' {
                $detail = [ordered]@{
                    type = 'detail-response'
                    ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                    data = [ordered]@{
                        srcClass    = $null
                        dstClass    = $null
                        service     = $null
                        ruleText    = $null
                        matched     = $null
                        listening   = $null
                        dns         = $null
                        first       = $null
                        last        = $null
                        total       = 0
                        allowed     = 0
                        dropped     = 0
                    }
                }
                try {
                    $row = $msg.row
                    if ($row) {
                        $dirPath = switch ("$($row.dir)".ToUpperInvariant()) {
                            'OUT'  { 'SEND' }
                            'SEND' { 'SEND' }
                            default { 'RECEIVE' }
                        }
                        # Contadores da linha selecionada (frontend envia total/allowed/dropped)
                        $detail.data.total = [int]$(if ($null -ne $row.total) { $row.total } else { 0 })
                        $detail.data.allowed = [int]$(
                            if ($null -ne $row.allowed) { $row.allowed }
                            elseif ($null -ne $row.allow) { $row.allow }
                            else { 0 }
                        )
                        $detail.data.dropped = [int]$(
                            if ($null -ne $row.dropped) { $row.dropped }
                            elseif ($null -ne $row.drop) { $row.drop }
                            else { 0 }
                        )
                        if ($row.first) { $detail.data.first = "$($row.first)" }
                        if ($row.last) { $detail.data.last = "$($row.last)" }

                        if (Get-Command -Name 'Get-WufwAddressClass' -ErrorAction SilentlyContinue) {
                            $detail.data.srcClass = Get-WufwAddressClass "$($row.src)"
                            $detail.data.dstClass = Get-WufwAddressClass "$($row.dst)"
                        }
                        if (Get-Command -Name 'Get-WufwServiceLabel' -ErrorAction SilentlyContinue) {
                            $detail.data.service = Get-WufwServiceLabel "$($row.port)"
                        }
                        if (Get-Command -Name 'Find-WufwMatchingDeclaredRule' -ErrorAction SilentlyContinue) {
                            $state = Get-WufwState
                            $entry = [pscustomobject]@{
                                SrcIp       = "$($row.src)"
                                DstIp       = "$($row.dst)"
                                DstPort     = "$($row.port)"
                                SrcPort     = "$($row.srcPort)"
                                Protocol    = "$($row.proto)"
                                Path        = $dirPath
                                Action      = "$($row.action)"
                                Application = "$($row.app)"
                            }
                            $match = Find-WufwMatchingDeclaredRule -Entry $entry -State $state
                            if ($match) {
                                $detail.data.matched = [ordered]@{
                                    number = [int]$match.Number
                                    text   = "$($match.Text)"
                                }
                                $detail.data.ruleText = "$($match.Text)"
                            }
                            $suggest = $null
                            if (Get-Command -Name 'Get-WufwFlowSuggestion' -ErrorAction SilentlyContinue) {
                                $suggest = Get-WufwFlowSuggestion -Row ([pscustomobject]@{
                                    Src = $row.src; Dst = $row.dst; Port = $row.port
                                    Proto = $row.proto; Dir = $(if ($dirPath -eq 'SEND') { 'OUT' } else { 'IN' })
                                }) -Allowed $detail.data.allowed -Dropped $detail.data.dropped `
                                   -SrcClass "$($detail.data.srcClass)"
                            }
                            if ($suggest) {
                                $detail.data.suggestedRule = "$($suggest.text)"
                                $detail.data.suggestedIntent = "$($suggest.intent)"
                                $detail.data.suggestedLabel = "$($suggest.label)"
                            }
                        }
                        # Só faz sentido para entrada: em saída, a porta é remota e
                        # um listener local homônimo seria correlação falsa.
                        if ($dirPath -ne 'SEND' -and (Get-Command -Name 'Get-WufwListeningProcess' -ErrorAction SilentlyContinue)) {
                            $lp = Get-WufwListeningProcess -Port "$($row.port)" -Proto "$($row.proto)"
                            if ($lp) {
                                # Frontend espera string legível no drawer
                                if ($lp -is [string]) { $detail.data.listening = $lp }
                                else {
                                    $name = "$($lp.ProcessName)"; if (-not $name) { $name = "$($lp.Name)" }
                                    $procId = "$($lp.Id)"; if (-not $procId) { $procId = "$($lp.ProcessId)" }
                                    $detail.data.listening = if ($name -or $procId) { "$name (PID $procId)" } else { "$lp" }
                                }
                            }
                        }
                    }
                } catch { }
                Send-WufwWsMessage $Client ($detail | ConvertTo-Json -Depth 6 -Compress)
            }
            'advisor-request' {
                try {
                    $advisorMessage = "$($msg.message)"
                    $started = Start-WufwAdvisorJob -Message $advisorMessage -Shared $Shared `
                        -AiEndpoint $AiEndpoint -Transport ws -ClientId "$($Client.Id)"
                    if (-not $started.Started) {
                        $advMsg = [ordered]@{
                            type = 'advisor-response'
                            ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                            data = $started.Data
                        }
                        Send-WufwWsMessage $Client ($advMsg | ConvertTo-Json -Depth 8 -Compress)
                    }
                }
                catch {
                    $advMsg = [ordered]@{
                        type = 'advisor-response'
                        ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                        data = New-WufwAdvisorResponseData -ErrorMessage "$($_.Exception.Message)"
                    }
                    Send-WufwWsMessage $Client ($advMsg | ConvertTo-Json -Depth 8 -Compress)
                }
            }
        }
    }
    catch {
        # Ignore malformed messages
    }
}

# ---------------------------------------------------------------------------
# HTTP ROUTING
# ---------------------------------------------------------------------------

function Test-WufwDashboardRequestOrigin {
    param($Request)
    $origin = $null
    $fetchSite = $null
    try { $origin = "$($Request.Headers['Origin'])" } catch { $origin = $null }
    try { $fetchSite = "$($Request.Headers['Sec-Fetch-Site'])" } catch { $fetchSite = $null }
    # Elementos como <img src="/api/..."> não precisam enviar Origin, mas os
    # browsers modernos identificam a navegação iniciada por outro site. Isso
    # impede que uma página externa use GETs caros do serviço local como CSRF.
    if (-not [string]::IsNullOrWhiteSpace($fetchSite) -and
        $fetchSite -notin @('same-origin', 'none')) {
        return $false
    }
    # Clientes não-browser não enviam Origin. Browsers enviam; nesse caso a
    # origem precisa ser exatamente a interface local que hospeda o painel.
    if ([string]::IsNullOrWhiteSpace($origin)) { return $true }
    try {
        $uri = [uri]$origin
        $hostOk = $uri.Host -in @('localhost', '127.0.0.1', '[::1]', '::1')
        $portOk = ($uri.Port -eq $Request.LocalEndPoint.Port) -or
            ($uri.IsDefaultPort -and $Request.LocalEndPoint.Port -in @(80, 443))
        return ($hostOk -and $portOk -and $uri.Scheme -in @('http', 'https'))
    }
    catch { return $false }
}

function Invoke-WufwDashboardRoute {
    <#
    .SYNOPSIS
        Roteia um request HTTP para o handler apropriado.
    .PARAMETER Context
        O HttpListenerContext do request.
    .PARAMETER Shared
        Estado compartilhado.
    .PARAMETER PublicDir
        Caminho absoluto para o diretorio public/.
    .PARAMETER AiEndpoint
        Endpoint IA (opcional).
    #>
    param($Context, $Shared, [string]$PublicDir, [string]$AiEndpoint = $null)

    $request  = $Context.Request
    $response = $Context.Response
    $path     = $request.Url.AbsolutePath.ToLowerInvariant()
    $method   = $request.HttpMethod.ToUpperInvariant()
    $wsAccepted = $false
    $responseDeferred = $false

    # Apply security headers to every response
    $secHeaders = Get-WufwSecurityHeaders
    foreach ($key in $secHeaders.Keys) {
        try { $response.AddHeader($key, $secHeaders[$key]) } catch { }
    }

    try {
        # --- WebSocket upgrade (não bloqueia o loop HTTP) ---
        if ($path -eq '/ws' -and $request.IsWebSocketRequest) {
            # CSWSH: outra página aberta no browser não pode anexar-se ao
            # socket local e ler estado/telemetria.
            if (-not (Test-WufwDashboardRequestOrigin $request)) {
                Write-WufwConsole "  WS recusado: Origin não permitida ($($request.Headers['Origin']))" 'Yellow'
                $response.StatusCode = 403
                $body = [Text.Encoding]::UTF8.GetBytes('{"error":"origin nao permitida"}')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }

            if ($Shared.Clients.Count -ge $script:WufwWsMaxClients) {
                $response.StatusCode = 503
                $body = [Text.Encoding]::UTF8.GetBytes('{"error":"limite de clientes WebSocket atingido"}')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }

            $client = Add-WufwWsClient -Context $Context -Shared $Shared
            if ($client) {
                $wsAccepted = $true
                $hello = [ordered]@{
                    type = 'hello'
                    ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                    data = [ordered]@{
                        version  = $script:WufwVersion
                        elevated = [bool]$Shared.Elevated
                        # A aba Apps depende disto: só o ETW traz o executável.
                        source       = "$($Shared.Source)"
                        sourceReason = "$($Shared.SourceReason)"
                        historyPaused = [bool]$Shared.HistoryPaused
                    }
                }
                Send-WufwWsMessage $client ($hello | ConvertTo-Json -Compress)

                $stateData = $Shared.State
                if ($stateData) {
                    $tmpRules = @(ConvertTo-WufwDashboardTemporary -State $stateData)
                    $shaped = [ordered]@{
                        active     = [bool]$stateData.enabled
                        defaults   = $stateData.defaults
                        logging    = "$($stateData.logging)"
                        drift      = $null
                        generation = [int]$stateData.generation
                        temporary  = $tmpRules
                        elevated   = [bool]$Shared.Elevated
                        logAccessible = [bool]$Shared.LogAccessible
                    }
                    $stateMsg = [ordered]@{ type = 'state'; ts = ([DateTimeOffset]::UtcNow.ToString('o')); data = $shaped }
                    Send-WufwWsMessage $client ($stateMsg | ConvertTo-Json -Depth 8 -Compress)
                }
                if ($Shared.ContextLine) {
                    Send-WufwWsMessage $client (([ordered]@{ type = 'context'; ts = ([DateTimeOffset]::UtcNow.ToString('o')); data = $Shared.ContextLine } | ConvertTo-Json -Compress))
                }
                if (@($Shared.BlindSpots).Count -gt 0) {
                    Send-WufwWsMessage $client (([ordered]@{ type = 'blindspots'; ts = ([DateTimeOffset]::UtcNow.ToString('o')); data = @($Shared.BlindSpots) } | ConvertTo-Json -Compress))
                }
                if (-not $Shared.LogAccessible) {
                    Send-WufwWsMessage $client (([ordered]@{
                        type = 'events-lost'
                        ts   = ([DateTimeOffset]::UtcNow.ToString('o'))
                        data = [ordered]@{ message = 'log do firewall inacessivel ou vazio'; lost = 0 }
                    } | ConvertTo-Json -Compress))
                }
            }
            return
        }

        # --- Static files ---
        if ($path -eq '/' -or $path -eq '') {
            $indexPath = Join-Path $PublicDir 'index.html'
            if (Test-Path -LiteralPath $indexPath) {
                $response.ContentType = 'text/html; charset=utf-8'
                # A versão vem da fonte única ($script:WufwVersion, wufw.ps1) e é
                # injetada no serve: sem build e sem segunda cópia para manter.
                $html = [IO.File]::ReadAllText($indexPath, [Text.Encoding]::UTF8).Replace('{{WUFW_VERSION}}', $script:WufwVersion)
                $bytes = [Text.Encoding]::UTF8.GetBytes($html)
                $response.ContentLength64 = $bytes.Length
                $response.OutputStream.Write($bytes, 0, $bytes.Length)
            }
            else {
                $response.StatusCode = 404
                $body = [Text.Encoding]::UTF8.GetBytes('Dashboard frontend nao encontrado.')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
            }
            return
        }

        if ($path.StartsWith('/public/')) {
            # Canonicaliza e exige que o arquivo fique DENTRO de PublicDir.
            # Nunca confiar em strip de "../" — ....// colapsa de volta para ../.
            $relPath = [uri]::UnescapeDataString($path.Substring('/public/'.Length))
            $relPath = $relPath -replace '/', [IO.Path]::DirectorySeparatorChar
            # Rejeita path absoluto embutido e null bytes
            if ([string]::IsNullOrWhiteSpace($relPath) -or $relPath.IndexOf([char]0) -ge 0 -or
                [IO.Path]::IsPathRooted($relPath)) {
                $response.StatusCode = 404
                $body = [Text.Encoding]::UTF8.GetBytes('Arquivo nao encontrado.')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }
            $pubRoot = [IO.Path]::GetFullPath($PublicDir)
            if (-not $pubRoot.EndsWith([IO.Path]::DirectorySeparatorChar)) {
                $pubRoot = $pubRoot + [IO.Path]::DirectorySeparatorChar
            }
            try {
                $filePath = [IO.Path]::GetFullPath((Join-Path $PublicDir $relPath))
            } catch {
                $response.StatusCode = 404
                $body = [Text.Encoding]::UTF8.GetBytes('Arquivo nao encontrado.')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }
            $underPublic = $filePath.StartsWith($pubRoot, [StringComparison]::OrdinalIgnoreCase) -or
                ("$filePath".Equals($pubRoot.TrimEnd([IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase))
            if (-not $underPublic -or -not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
                $response.StatusCode = 404
                $body = [Text.Encoding]::UTF8.GetBytes('Arquivo nao encontrado.')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }
            $response.ContentType = "$(Get-WufwMimeType $filePath); charset=utf-8"
            $bytes = [IO.File]::ReadAllBytes($filePath)
            $response.ContentLength64 = $bytes.Length
            $response.OutputStream.Write($bytes, 0, $bytes.Length)
            return
        }

        # --- REST API ---
        if ($path.StartsWith('/api/')) {
            $response.ContentType = 'application/json; charset=utf-8'
            if (-not (Test-WufwDashboardRequestOrigin $request)) {
                $response.StatusCode = 403
                $body = [Text.Encoding]::UTF8.GetBytes('{"error":"origin nao permitida"}')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
                return
            }

            if ($path -eq '/api/rules') {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $state = Get-WufwState
                $rules = @()
                if ($state.rules) {
                    $idx = 0
                    foreach ($r in $state.rules) {
                        $idx++
                        $ruleStr = ''
                        try { $ruleStr = ConvertTo-WufwRuleString $r } catch { $ruleStr = "$r" }
                        # O painel expande cada regra: sem estes campos o detalhe
                        # exibiria 'any' para tudo, escondendo o escopo real.
                        $rules += [ordered]@{
                            index = $idx
                            id    = "$($r.id)"
                            text  = $ruleStr
                            action = "$($r.action)"
                            direction = "$($r.direction)"
                            protocol = $(if ($r.proto) { "$($r.proto)" } else { 'any' })
                            port     = $(if ($r.toPort) { "$($r.toPort)" } else { 'any' })
                            fromPort = $(if ($r.fromPort) { "$($r.fromPort)" } else { $null })
                            from     = $(if ($r.from) { "$($r.from)" } else { 'any' })
                            to       = $(if ($r.to) { "$($r.to)" } else { 'any' })
                            profile  = $(if ($r.profile) { "$($r.profile)" } else { 'any' })
                            app      = $(if ($r.app) { "$($r.app)" } else { $null })
                            expiresAt = $(if ($r.expiresAt) { "$($r.expiresAt)" } else { $null })
                        }
                    }
                }
                # -InputObject: o pipeline desenrola o array e emitiria '' para 0
                # regras e um objeto solto para 1. O contrato do frontend é array.
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject @($rules) -Depth 8 -Compress)
            }
            elseif ($path -eq '/api/exposure') {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                # Enumerar portas em escuta custa ~centenas de ms; o painel
                # consulta sob demanda, não no tick do coletor.
                $expo = $null
                try {
                    if (Get-Command -Name 'Get-WufwExposureReport' -ErrorAction SilentlyContinue) {
                        $state = $null
                        try { $state = Get-WufwState } catch { }
                        $expo = Get-WufwExposureReport -State $state
                    }
                }
                catch { $expo = $null }
                if (-not $expo) {
                    $expo = [ordered]@{
                        generatedAt = (Get-Date).ToString('o'); defaultIncoming = 'deny'
                        counts = [ordered]@{ exposed = 0; protected = 0; local = 0; total = 0 }
                        endpoints = @(); unavailable = $true
                    }
                }
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject $expo -Depth 8 -Compress)
            }
            elseif ($path.StartsWith('/api/resolve')) {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                # O servidor é um laço único: cada consulta DNS custa até 400ms
                # e travaria todo o painel se viessem às dezenas. Teto de itens
                # E orçamento total de tempo — o que não couber volta como null
                # e o frontend pede de novo depois (o cache faz o resto).
                $ips = @()
                if ($request.Url.Query -match '[?&]ips=([^&]+)') {
                    $ips = @(([uri]::UnescapeDataString($Matches[1]) -split ',') |
                        ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
                }
                $mapa = [ordered]@{}
                $limite = 12
                $relogio = [Diagnostics.Stopwatch]::StartNew()
                $orcamentoMs = 1200
                $n = 0
                foreach ($ip in $ips) {
                    if ($n -ge $limite) { break }
                    $n++
                    # Endereço inválido nunca vira consulta: seria o timeout
                    # inteiro gasto para descobrir o óbvio.
                    $valido = $false
                    try { [void][System.Net.IPAddress]::Parse($ip); $valido = $true } catch { }
                    if (-not $valido) { $mapa[$ip] = $null; continue }
                    if (-not (Get-Command -Name 'Test-WufwResolvableAddress' -ErrorAction SilentlyContinue)) {
                        $mapa[$ip] = $null; continue
                    }
                    if (-not (Test-WufwResolvableAddress $ip)) { $mapa[$ip] = $null; continue }
                    # Estourou o orçamento: OMITE do mapa em vez de devolver
                    # null. null significa "consultei e não tem nome", e o
                    # cliente grava isso para sempre — devolver null aqui
                    # marcaria como sem-nome algo que nem chegou a ser
                    # consultado. Ausente = o cliente tenta de novo.
                    if ($relogio.ElapsedMilliseconds -ge $orcamentoMs) { continue }
                    $mapa[$ip] = $(try { Get-WufwReverseDns -Ip $ip } catch { $null })
                }
                $relogio.Stop()
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject ([ordered]@{
                    names = $mapa
                    pending = @(@($ips) | Where-Object { -not $mapa.Contains("$_") })
                }) -Depth 4 -Compress)
            }
            elseif ($path -eq '/api/posture') {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $range = '24h'
                if ($request.Url.Query -match '[?&]range=(24h|7d|30d)') { $range = $Matches[1] }
                $diff = $null
                try {
                    if (Get-Command -Name 'Compare-WufwPosture' -ErrorAction SilentlyContinue) {
                        $diff = Compare-WufwPosture -Range $range
                    }
                }
                catch { $diff = $null }
                if (-not $diff) {
                    $diff = [ordered]@{
                        range = $range; baseline = $null; hasBaseline = $false
                        changes = @(); changeCount = 0; unavailable = $true
                    }
                }
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject $diff -Depth 6 -Compress)
            }
            elseif ($path -eq '/api/audit') {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $audit = $null
                try {
                    if (Get-Command -Name 'Get-WufwDeepAudit' -ErrorAction SilentlyContinue) {
                        $state = $null
                        try { $state = Get-WufwState } catch { }
                        if ($state) {
                            $raw = Get-WufwDeepAudit -State $state
                            $issueMsgs = @{
                                'duplicates'            = 'Regras declaradas duplicadas'
                                'shadowed'              = 'Regras sombreada(s) por outra mais ampla'
                                'orphaned-programs'     = 'Programas referenciados inexistentes'
                                'orphaned-services'     = 'Serviços referenciados inexistentes'
                                'expired-temporary'     = 'Regras temporárias expiradas ainda no estado'
                                'temporary-task-missing'= 'Há temporárias sem tarefa agendada'
                                'temporary-task-orphaned' = 'Tarefa de temporárias órfã (sem regras)'
                                'fragment-pressure'     = 'Muitas regras compiladas (pressão de fragmentos)'
                                'learning-ready'        = 'Sessão learn pronta para revisão'
                            }
                            $checks = @(foreach ($iss in @($raw.issues)) {
                                $sev = "$($iss.severity)".ToLowerInvariant()
                                $level = switch ($sev) {
                                    'error'   { 'error' }
                                    'warning' { 'warn' }
                                    'info'    { 'ok' }
                                    default   { 'warn' }
                                }
                                $type = "$($iss.type)"
                                $msg = if ($issueMsgs.ContainsKey($type)) { $issueMsgs[$type] } else { $type }
                                if ($iss.count -gt 0 -and $type -notin @('learning-ready')) {
                                    $msg = "$msg ($($iss.count))"
                                }
                                [ordered]@{
                                    level    = $level
                                    name     = $type
                                    category = $type
                                    message  = $msg
                                    count    = [int]$iss.count
                                    severity = $sev
                                    type     = $type
                                }
                            })
                            $errs = @($checks | Where-Object { $_.level -eq 'error' }).Count
                            $warns = @($checks | Where-Object { $_.level -eq 'warn' }).Count
                            $score = [Math]::Max(0, 100 - ($errs * 15) - ($warns * 5))
                            $audit = [ordered]@{
                                generatedAt = $raw.generatedAt
                                score       = $score
                                checks      = $checks
                                issues      = $checks
                                declared    = $raw.declared
                                temporary   = $raw.temporary
                                learning    = $raw.learning
                                external    = $raw.external
                            }
                        }
                    }
                } catch { }
                Send-WufwJsonResponse $response ($audit | ConvertTo-Json -Depth 10 -Compress)
            }
            elseif ($path.StartsWith('/api/logs')) {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $lines = 200
                $qs = $request.Url.Query
                # [int] em '99999999999' lançaria e derrubaria o request em 500.
                if ($qs -match '[?&]lines=(\d{1,9})') { $lines = [Math]::Max(1, [Math]::Min([int]$Matches[1], 5000)) }
                $wantDrops = $qs -match '[?&]drops=true'
                $wantAllows = $qs -match '[?&]allows=true'
                $portFilter = $null; $protoFilter = $null; $fromFilter = $null
                if ($qs -match '[?&]port=([^&]+)') { $portFilter = [uri]::UnescapeDataString($Matches[1]) }
                if ($qs -match '[?&]proto=([^&]+)') { $protoFilter = [uri]::UnescapeDataString($Matches[1]).ToUpperInvariant() }
                if ($qs -match '[?&]from=([^&]+)') { $fromFilter = [uri]::UnescapeDataString($Matches[1]) }

                $logData = @()
                try {
                    $source = @()
                    if ($Shared.Buffer -and $Shared.Buffer.Count -gt 0) {
                        $source = @($Shared.Buffer)
                    }
                    else {
                        $source = @(Read-WufwDashboardLogTail -Source "$($Shared.Source)")
                    }
                    if ($wantDrops) { $source = @($source | Where-Object { $_.Action -eq 'DROP' }) }
                    if ($wantAllows) { $source = @($source | Where-Object { $_.Action -eq 'ALLOW' }) }
                    if ($portFilter) { $source = @($source | Where-Object { "$($_.DstPort)" -eq $portFilter }) }
                    if ($protoFilter) {
                        $source = @($source | Where-Object {
                            (Normalize-WufwLogProtocol $_.Protocol) -eq (Normalize-WufwLogProtocol $protoFilter)
                        })
                    }
                    if ($fromFilter) { $source = @($source | Where-Object { "$($_.SrcIp)" -like "*$fromFilter*" }) }
                    if ($source.Count -gt $lines) {
                        $source = @($source | Select-Object -Last $lines)
                    }
                    $logData = @(foreach ($e in $source) {
                        [ordered]@{
                            ts     = if ($e.Time) { ([DateTimeOffset]$e.Time).ToString('o') } else { $null }
                            action = "$($e.Action)"
                            proto  = "$(Normalize-WufwLogProtocol $e.Protocol)"
                            src    = "$($e.SrcIp)"
                            srcPort = "$($e.SrcPort)"
                            dst    = "$($e.DstIp)"
                            dstPort = "$($e.DstPort)"
                            dir    = "$($e.Path)"
                            size   = "$($e.Size)"
                            app    = "$($e.Application)"
                        }
                    })
                } catch { }
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject @($logData) -Depth 6 -Compress)
            }
            elseif ($path.StartsWith('/api/history')) {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $range = '24h'
                $qs = $request.Url.Query
                if ($qs -match '[?&]range=(24h|7d|30d)') { $range = $Matches[1] }
                $history = [ordered]@{ buckets = @(); topSources = @(); topPorts = @() }
                try {
                    if (Get-Command -Name 'Get-WufwHistory' -ErrorAction SilentlyContinue) {
                        $history = Get-WufwHistory -Range $range
                    }
                } catch { }
                # Em 24h os buckets são os ticks crus, e cada tick carrega
                # topSources/topPorts/alerts próprios — ~1 MiB de JSON por
                # requisição num dia de coleta. Os gráficos leem só t/allow/drop
                # de cada ponto; origens e portas vêm dos campos agregados no
                # topo. Projetar aqui (e não em Get-WufwHistory) preserva o
                # contrato que MCP e self-test dependem.
                if ($history -is [Collections.IDictionary] -and $history.Contains('buckets')) {
                    $history = [ordered]@{
                        buckets = @(foreach ($b in @($history.buckets)) {
                            [ordered]@{
                                t     = "$($b.t)"
                                total = [int]$b.total
                                allow = [int]$b.allow
                                drop  = [int]$b.drop
                                'in'  = [int]$b.'in'
                                out   = [int]$b.out
                                noise = [int]$b.noise
                                lost  = [int]$b.lost
                            }
                        })
                        topSources = @($history.topSources)
                        topPorts   = @($history.topPorts)
                        alerts     = @($history.alerts)
                        alertCount = [int]$history.alertCount
                        range      = "$($history.range)"
                    }
                }
                Send-WufwJsonResponse $response (ConvertTo-Json -InputObject $history -Depth 6 -Compress)
            }
            elseif ($path -eq '/api/advisor/config') {
                if ($method -ne 'GET') { $response.StatusCode = 405; return }
                $cfg = $null
                try {
                    if (Get-Command -Name 'Get-WufwAdvisorConfig' -ErrorAction SilentlyContinue) {
                        $cfg = Get-WufwAdvisorConfig
                    }
                } catch { }
                $safe = $null
                if ($cfg) {
                    $masked = $null
                    try { $masked = Get-WufwAdvisorMaskedKey } catch { }
                    $safe = [ordered]@{
                        endpoint     = "$($cfg.endpoint)"
                        keyConfigured = ($cfg.keyEncrypted -ne $null)
                        keyMasked    = $masked
                        model        = $cfg.model
                        configuredAt = $cfg.configuredAt
                    }
                }
                Send-WufwJsonResponse $response ($safe | ConvertTo-Json -Depth 4 -Compress)
            }
            elseif ($path -eq '/api/advisor/chat') {
                if ($method -ne 'POST') { $response.StatusCode = 405; return }
                $bodyRaw = Read-WufwRequestBody $request
                $bodyObj = $bodyRaw | ConvertFrom-Json
                $userMsg = "$($bodyObj.message)"
                $started = Start-WufwAdvisorJob -Message $userMsg -Shared $Shared `
                    -AiEndpoint $AiEndpoint -Transport http -HttpResponse $response
                if (-not $started.Started) {
                    $response.StatusCode = [int]$started.StatusCode
                    Send-WufwJsonResponse $response ($started.Data | ConvertTo-Json -Depth 8 -Compress)
                }
                else {
                    # A conexão HTTP permanece aberta, mas o loop atende outros
                    # requests; Complete-WufwAdvisorJobs escreve a resposta.
                    $responseDeferred = $true
                }
            }
            else {
                $response.StatusCode = 404
                $body = [Text.Encoding]::UTF8.GetBytes('{"error":"endpoint nao encontrado"}')
                $response.ContentLength64 = $body.Length
                $response.OutputStream.Write($body, 0, $body.Length)
            }
            return
        }

        # --- 404 for everything else ---
        $response.StatusCode = 404
        $body = [Text.Encoding]::UTF8.GetBytes('Nao encontrado.')
        $response.ContentLength64 = $body.Length
        $response.OutputStream.Write($body, 0, $body.Length)
    }
    catch [System.IO.InvalidDataException] {
        try {
            $response.StatusCode = 413
            $errBody = [Text.Encoding]::UTF8.GetBytes('{"error":"payload excede o limite de 1 MiB"}')
            $response.ContentLength64 = $errBody.Length
            $response.OutputStream.Write($errBody, 0, $errBody.Length)
        } catch { }
    }
    catch [System.ArgumentException] {
        try {
            $response.StatusCode = 400
            $errJson = @{error="$($_.Exception.Message)"} | ConvertTo-Json -Compress
            $errBody = [Text.Encoding]::UTF8.GetBytes($errJson)
            $response.ContentLength64 = $errBody.Length
            $response.OutputStream.Write($errBody, 0, $errBody.Length)
        } catch { }
    }
    catch {
        try {
            $response.StatusCode = 500
            $errJson = @{error="$($_.Exception.Message)"} | ConvertTo-Json -Compress
            $errBody = [Text.Encoding]::UTF8.GetBytes($errJson)
            $response.ContentLength64 = $errBody.Length
            $response.OutputStream.Write($errBody, 0, $errBody.Length)
        } catch { }
    }
    finally {
        # Após AcceptWebSocketAsync o response HTTP é transferido ao socket WS;
        # fechar OutputStream aqui derruba o handshake recém-aceito.
        if (-not $wsAccepted -and -not $responseDeferred) {
            try { $response.OutputStream.Close() } catch { }
        }
    }
}

function Send-WufwJsonResponse {
    <#
    .SYNOPSIS
        Envia uma resposta JSON HTTP.
    #>
    param($Response, [string]$Json)
    $Response.ContentType = 'application/json; charset=utf-8'
    $bytes = [Text.Encoding]::UTF8.GetBytes($Json)
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
}

function Resolve-WufwDashboardSource {
    <#
    .SYNOPSIS
        Escolhe entre ETW e pfirewall.log, e diz por quê.
    .DESCRIPTION
        ETW (eventos WFP 5156/5157) é a única fonte que traz o executável
        responsável pelo fluxo. Mas só vale a pena quando produz eventos:
        exige elevação, log Security legível e pelo menos uma das auditorias
        (sucesso/falha) ligada. Com as duas desligadas o ETW entrega ZERO
        eventos — trocar o arquivo por ele nesse estado transformaria um painel
        parcial num painel vazio, que é pior. Nesse caso ficamos no arquivo e
        registramos o motivo, para a escolha nunca ser silenciosa.
    .OUTPUTS
        @{ Source; Reason; EtwFlags }
    #>
    param([switch]$PreferFile)

    if ($PreferFile) {
        return @{ Source = 'file'; Reason = 'fonte fixada em arquivo por opção'; EtwFlags = $null }
    }
    $elevado = $false
    try {
        $elevado = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
                   ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { $elevado = $false }
    if (-not $elevado) {
        return @{ Source = 'file'; Reason = 'sem elevação: o log Security exige terminal elevado; sem ETW não há atribuição de processo'; EtwFlags = $null }
    }
    if (-not (Get-Command -Name 'New-WufwEtwReader' -ErrorAction SilentlyContinue)) {
        return @{ Source = 'file'; Reason = 'suporte a ETW indisponível nesta instalação'; EtwFlags = $null }
    }
    try { [void](Get-WinEvent -ListLog Security -ErrorAction Stop) }
    catch {
        return @{ Source = 'file'; Reason = "log Security ilegível: $($_.Exception.Message)"; EtwFlags = $null }
    }
    $flags = $null
    try { $flags = Get-WufwEtwAuditFlags }
    catch {
        return @{ Source = 'file'; Reason = "política de auditoria WFP não pôde ser consultada: $($_.Exception.Message)"; EtwFlags = $null }
    }
    if (($flags -band 3) -eq 0) {
        return @{
            Source = 'file'
            Reason = "auditoria WFP desligada (sucesso e falha): o ETW não produziria evento algum. Habilite com: wufw etw enable both"
            EtwFlags = $flags
        }
    }
    return @{ Source = 'etw'; Reason = 'ETW ativo: fluxos trazem o executável responsável'; EtwFlags = $flags }
}

function Read-WufwDashboardLogTail {
    <#
    .SYNOPSIS
        Lê apenas a cauda do(s) arquivo(s) de log do firewall.
    .DESCRIPTION
        Fallback do /api/logs quando a janela em memória está vazia. Criar um
        reader com -FromEnd:$false relia o pfirewall.log INTEIRO, de forma
        síncrona, dentro do loop único do servidor — a cada request e a cada
        mudança de filtro no painel. Aqui o offset é recuado no máximo
        $MaxBytes a partir do fim; a primeira linha pode sair cortada e é
        descartada por ConvertFrom-WufwLogLine.
    #>
    param([int]$MaxBytes = 524288, [string]$Source = 'file', [int]$MaxEvents = 2000)
    if (-not (Get-Command -Name 'New-WufwTrafficReader' -ErrorAction SilentlyContinue)) { return @() }
    # Com o coletor em ETW, ler a cauda do arquivo devolveria uma fonte
    # DIFERENTE da que alimenta o painel: os mesmos filtros trariam outro
    # conjunto de eventos, e sem executável. O fallback tem de seguir a fonte.
    if ($Source -eq 'etw') {
        $prevEtw = $ErrorActionPreference
        $ErrorActionPreference = 'Stop'
        try {
            $r = New-WufwEtwReader -FromEnd $false
            return @(Read-WufwEtwEntries -Reader $r -MaxEvents $MaxEvents)
        }
        catch { return @() }
        finally { $ErrorActionPreference = $prevEtw }
    }
    # Sem elevação, Test-Path/Get-Item sobre o pfirewall.log emitem erro NÃO
    # terminante: o catch do chamador não dispara e o registro cru vai parar no
    # console a cada GET /api/logs. Elevar para Stop torna a falha capturável
    # aqui. O coletor (Update-WufwDashboardTraffic) faz o mesmo por conta
    # própria e depende da exceção para marcar LogAccessible=$false, então esse
    # sinal de ponto cego continua intacto.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    try {
        $reader = New-WufwTrafficReader -Filter @{ Source = 'file' } -FromEnd:$true
        foreach ($sub in @($reader.Readers)) {
            if ($null -eq $sub) { continue }
            $sub.Offset = [Math]::Max(0L, [int64]$sub.Offset - $MaxBytes)
        }
        return @(Read-WufwTrafficEntries $reader)
    }
    catch { return @() }
    finally { $ErrorActionPreference = $prevEap }
}

function Read-WufwRequestBody {
    <#
    .SYNOPSIS
        Le o corpo de um request HTTP como string UTF-8.
    #>
    param($Request, [int]$MaxBytes = 1048576)
    if (-not $Request.HasEntityBody) { return '' }
    if ($Request.ContentLength64 -gt $MaxBytes) {
        throw [IO.InvalidDataException]::new('payload excede o limite permitido.')
    }
    $memory = [IO.MemoryStream]::new()
    try {
        $buffer = [byte[]]::new(8192)
        while (($read = $Request.InputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($memory.Length + $read -gt $MaxBytes) {
                throw [IO.InvalidDataException]::new('payload excede o limite permitido.')
            }
            $memory.Write($buffer, 0, $read)
        }
        $encoding = if ($Request.ContentEncoding) { $Request.ContentEncoding } else { [Text.Encoding]::UTF8 }
        return $encoding.GetString($memory.ToArray())
    }
    finally { $memory.Dispose() }
}

# ---------------------------------------------------------------------------
# COLLECTOR — periodic traffic polling for WS broadcast
# ---------------------------------------------------------------------------

function Get-WufwDashboardVisibleEntries {
    param($Entries, $View, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)

    $windowSeconds = [Math]::Max(5, [Math]::Min(86400, [int]$View.Window))
    $cutoff = $Now.AddSeconds(-$windowSeconds)
    $visible = @(@($Entries) | Where-Object { $_.Time -and ([DateTimeOffset]$_.Time) -ge $cutoff })
    if ($View.DropsOnly) { $visible = @($visible | Where-Object { $_.Action -ne 'ALLOW' }) }
    elseif ($View.AllowsOnly) { $visible = @($visible | Where-Object { $_.Action -ne 'DROP' }) }

    if ($View.RuntimeFilter -and (Get-Command -Name 'ConvertFrom-WufwLogFilterArgs' -ErrorAction SilentlyContinue)) {
        try {
            $rawTokens = @("$($View.RuntimeFilter)" -split '\s+' | Where-Object { $_ })
            $tokens = New-Object System.Collections.ArrayList
            $i = 0
            while ($i -lt $rawTokens.Count) {
                $t = "$($rawTokens[$i])".ToLowerInvariant()
                switch ($t) {
                    'drops'  { [void]$tokens.Add('--drops') }
                    'allows' { [void]$tokens.Add('--allows') }
                    'in'     { [void]$tokens.Add('in') }
                    'out'    { [void]$tokens.Add('out') }
                    { $_ -in @('port','not-port','proto','from','to','app') } {
                        if ($i + 1 -ge $rawTokens.Count) { throw "'$t' exige um valor." }
                        [void]$tokens.Add("--$t")
                        [void]$tokens.Add($rawTokens[++$i])
                    }
                    default { [void]$tokens.Add($rawTokens[$i]) }
                }
                $i++
            }
            if ($tokens.Count -gt 0) {
                # ConvertFrom-WufwLogFilterArgs recusa --app sem a fonte ETW.
                # A fonte é uma propriedade da captura, não um campo digitado
                # pelo usuário; inclua-a no contrato interno ao detalhar Apps.
                if (@($tokens) -contains '--app') {
                    [void]$tokens.Add('--source')
                    [void]$tokens.Add($(if ($View.Source) { "$($View.Source)" } else { 'file' }))
                }
                $runtime = ConvertFrom-WufwLogFilterArgs @($tokens.ToArray())
                $visible = @($visible | Where-Object { Test-WufwLogFilter $_ $runtime })
            }
        }
        catch {
            # O estado enviado pelo frontend já é validado em tamanho e tipo.
            # Um filtro semanticamente inválido não altera a captura.
        }
    }
    return @($visible)
}

function Invoke-WufwDashboardTick {
    <#
    .SYNOPSIS
        Executa um tick de coleta: le logs, calcula summary, envia via WS.
    .PARAMETER Shared
        Estado compartilhado sincronizado.
    #>
    param($Shared)

    $now = [DateTimeOffset]::UtcNow
    # O buffer atende todas as abas. Retém a maior janela solicitada; pausar
    # uma visualização nunca interrompe coleta, histórico ou alertas.
    $requestedWindows = @([int]$Shared.Window)
    foreach ($client in @($Shared.Clients.Values)) {
        if ($client.Window) { $requestedWindows += [int]$client.Window }
    }
    $windowSeconds = [Math]::Max(5, [Math]::Min(86400, [int](($requestedWindows | Measure-Object -Maximum).Maximum)))
    $bufferCap = if ($Shared.BufferCap) { [int]$Shared.BufferCap } else { 50000 }

    # Estado WUFW
    $state = $null
    try { $state = Get-WufwState } catch { }
    $Shared.State = $state

    # Reader incremental (file tail), criado uma vez
    if (-not $Shared.Reader) {
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Stop'
            try {
                $filter = @{ Source = "$($Shared.Source)" }
                $Shared.Reader = New-WufwTrafficReader -Filter $filter -FromEnd:$true
                if ($filter.Source -eq 'etw') {
                    # Criar o reader ETW não prova leitura; uma consulta vazia
                    # sim. Sem isso, um Security ilegível só apareceria como
                    # painel eternamente sem eventos.
                    [void](Get-WinEvent -ListLog Security -ErrorAction Stop)
                }
                else {
                    # Prova de acesso real: Test-Path em pfirewall.log pode só emitir
                    # erro não-terminante sob ACL restrita.
                    foreach ($path in @(Get-WufwLogFiles)) {
                        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { continue }
                        $fs = [System.IO.File]::Open(
                            $path,
                            [System.IO.FileMode]::Open,
                            [System.IO.FileAccess]::Read,
                            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
                        )
                        $fs.Dispose()
                    }
                }
                $Shared.LogAccessible = $true
            }
            finally { $ErrorActionPreference = $prevEap }
        }
        catch {
            $Shared.LogAccessible = $false
            $Shared.Reader = $null
        }
    }

    # Ler novos eventos e manter janela deslizante
    $newEntries = @()
    if ($Shared.Reader) {
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Stop'
            try {
                $newEntries = @(Read-WufwTrafficEntries $Shared.Reader)
                $Shared.LogAccessible = $true
            }
            finally { $ErrorActionPreference = $prevEap }
        }
        catch {
            $Shared.LogAccessible = $false
            $newEntries = @()
        }
    }

    $buffer = $Shared.Buffer
    foreach ($e in $newEntries) {
        if (-not $e.Time) { $e | Add-Member -NotePropertyName Time -NotePropertyValue (Get-Date) -Force }
        if ($e.Action -eq 'INFO-EVENTS-LOST') {
            $Shared.Session.Lost++
        }
        else {
            $Shared.Session.Total++
            if ($e.Action -eq 'DROP') { $Shared.Session.Dropped++ }
            elseif ($e.Action -eq 'ALLOW') { $Shared.Session.Allowed++ }
        }
        [void]$buffer.Add($e)
    }

    $cutoff = (Get-Date).AddSeconds(-$windowSeconds)
    if ($buffer.Count -gt 0) {
        $kept = [Collections.Generic.List[object]]::new()
        foreach ($e in $buffer) {
            if ($e.Time -ge $cutoff) { [void]$kept.Add($e) }
        }
        if ($kept.Count -gt $bufferCap) {
            $kept.RemoveRange(0, $kept.Count - $bufferCap)
        }
        $Shared.Buffer = $kept
        $buffer = $kept
    }

    # Summary padrão preservado para diagnóstico/REST. Cada WebSocket recebe
    # abaixo uma visão própria, sem interferência entre abas.
    $visible = @(Get-WufwDashboardVisibleEntries -Entries @($buffer) -View $Shared -Now $now)
    $summary = Get-WufwLogSummary -Entries $visible -Top 20 -IncludeNoise:([bool]$Shared.ShowNoise)
    $Shared.Summary = $summary

    # Alertas são segurança, não preferência visual: filtros e pausa de uma aba
    # nunca podem ocultá-los nem removê-los do histórico.
    # A janela de detecção é fixa e recente. Usar a maior janela visual
    # solicitada por qualquer aba repetiria durante horas alertas de tráfego
    # antigo e permitiria que preferências de UI alterassem a semântica de
    # segurança.
    $securityCutoff = $now.AddSeconds(-60)
    $securityEntries = @($buffer | Where-Object {
        $_.Time -and ([DateTimeOffset]$_.Time) -ge $securityCutoff
    })
    $alerts = @(Get-WufwMonitorAlerts -Entries $securityEntries)
    if (-not $Shared.KnownSources) { $Shared.KnownSources = @{} }
    foreach ($src in @(Get-WufwNewExternalSources -Entries $securityEntries -Known $Shared.KnownSources)) {
        $alerts += @{ Type = 'newsource'; Source = $src; Text = "novo endereço externo na janela: $src" }
    }
    $Shared.Alerts = $alerts

    # Contexto e blind spots (paridade com o monitor TUI)
    $contextLine = $null
    $blindSpots = @()
    try {
        if (Get-Command -Name 'Get-WufwMonitorContextLine' -ErrorAction SilentlyContinue) {
            $contextLine = Get-WufwMonitorContextLine -State $state -NowUtc $now
        }
        if (Get-Command -Name 'Get-WufwMonitorBlindSpots' -ErrorAction SilentlyContinue) {
            $blindSpots = @(Get-WufwMonitorBlindSpots -Source "$($Shared.Source)" -State $state -EtwFlags $Shared.EtwFlags)
        }
        if (-not $Shared.LogAccessible) {
            $blindSpots += $(if ($Shared.Source -eq 'etw') {
                'log Security ilegivel — painel de trafego ficara vazio ate a leitura de eventos WFP ser restaurada'
            } else {
                'log do firewall inacessivel — painel de trafego ficara vazio ate o ACL/caminho ser corrigido'
            })
        }
        # A falta de atribuição de processo NÃO entra aqui: blindSpots vira
        # "Possível causa" no estado vazio das tabelas, e essa limitação não
        # explica tabela vazia — explica coluna ausente. Vai pela faixa do topo,
        # alimentada por ws.sourceReason.
    } catch { }
    $Shared.ContextLine = $contextLine
    $Shared.BlindSpots = $blindSpots

    # Sparkline (eventos novos por tick, nao o total da janela)
    $sparkBuffer = $Shared['_sparkBuffer']
    if (-not $sparkBuffer) {
        $sparkBuffer = [Collections.Generic.List[int]]::new()
        $Shared['_sparkBuffer'] = $sparkBuffer
    }
    [void]$sparkBuffer.Add(@($newEntries).Count)
    if ($sparkBuffer.Count -gt 40) { $sparkBuffer.RemoveAt(0) }

    # History: acumula os eventos e grava UMA linha por minuto, com o delta do
    # período — não o total da janela deslizante.
    #  - delta: Get-WufwHistory soma as linhas para montar os buckets de 7d/30d;
    #    gravar o total da janela (que reconta os mesmos eventos a cada 2s)
    #    inflaria os números históricos em ~janela/intervalo vezes.
    #  - 1/minuto: a 2s seriam ~43k linhas/dia; /api/history?range=30d faz
    #    ConvertFrom-Json linha a linha no loop único do servidor e devolveria
    #    ~1,3M pontos ao browser.
    $histAccum = $Shared['_histAccum']
    if ($null -eq $histAccum) {
        $histAccum = [Collections.Generic.List[object]]::new()
        $Shared['_histAccum'] = $histAccum
    }
    foreach ($e in $newEntries) {
        if ($histAccum.Count -ge $bufferCap) { break }
        [void]$histAccum.Add($e)
    }
    if ($null -eq $Shared['_histLastFlush']) { $Shared['_histLastFlush'] = $now.AddSeconds(-60) }
    if (($now - [DateTimeOffset]$Shared['_histLastFlush']).TotalSeconds -ge 60) {
        try {
            if (Get-Command -Name 'Add-WufwHistoryTick' -ErrorAction SilentlyContinue) {
                $deltaSummary = Get-WufwLogSummary -Entries @($histAccum) -Top 10 -IncludeNoise:$true
                Add-WufwHistoryTick -Summary $deltaSummary -Alerts $alerts -Now $now
                $Shared.HistoryPaused = -not [bool]$script:WufwHistoryLastWriteOk
            }
            # Rotação também em execução longa; sem isto só o start do processo
            # apagava arquivos vencidos.
            $day = $now.UtcDateTime.Date
            if ($Shared['_histDay'] -ne $day) {
                $Shared['_histDay'] = $day
                if (Get-Command -Name 'Remove-WufwHistoryOld' -ErrorAction SilentlyContinue) {
                    Remove-WufwHistoryOld -KeepDays 30
                }
            }
        } catch { $Shared.HistoryPaused = $true }
        $histAccum.Clear()
        $Shared['_histLastFlush'] = $now
    }

    # Retrato de postura. Enumerar portas em escuta custa centenas de ms, então
    # não pode ir no tick; a cada 5min basta para "o que mudou desde ontem", e
    # Add-WufwPostureSnapshot só grava quando algo de fato mudou.
    if ($null -eq $Shared['_postLast']) { $Shared['_postLast'] = $now.AddMinutes(-10) }
    if (($now - [DateTimeOffset]$Shared['_postLast']).TotalSeconds -ge 300) {
        $Shared['_postLast'] = $now
        try {
            if (Get-Command -Name 'Add-WufwPostureSnapshot' -ErrorAction SilentlyContinue) {
                [void](Add-WufwPostureSnapshot -Snapshot (Get-WufwPostureSnapshot -State $state) -Now $now)
            }
        } catch { }
    }

    # Notifications (toast)
    try {
        if ($alerts.Count -gt 0 -and (Get-Command -Name 'Test-WufwAlertNotifications' -ErrorAction SilentlyContinue)) {
            Test-WufwAlertNotifications -Alerts $alerts
        }
    } catch { }

    if ($Shared.Clients.Count -eq 0) { return }

    # Broadcast traffic
    # Beacons: O(n log n) sobre o buffer inteiro da sessão, então throttled.
    # A janela visível é curta demais para revelar cadência de minutos.
    if ($null -eq $Shared['_beaconLast']) { $Shared['_beaconLast'] = $now.AddMinutes(-5) }
    if (($now - [DateTimeOffset]$Shared['_beaconLast']).TotalSeconds -ge 60) {
        $Shared['_beaconLast'] = $now
        try {
            if (Get-Command -Name 'Get-WufwBeaconCandidates' -ErrorAction SilentlyContinue) {
                $Shared.Beacons = @(Get-WufwBeaconCandidates -Entries @($Shared.Buffer))
            }
        } catch { $Shared.Beacons = @() }
    }

    foreach ($client in @($Shared.Clients.Clone().Values)) {
        if ($client.Socket.State -ne [System.Net.WebSockets.WebSocketState]::Open -or $client.Paused) { continue }
        $clientVisible = @(Get-WufwDashboardVisibleEntries -Entries @($buffer) -View $client -Now $now)
        $clientSummary = Get-WufwLogSummary -Entries $clientVisible -Top 20 -IncludeNoise:([bool]$client.ShowNoise)
        $clientWindow = [Math]::Max(5, [Math]::Min(86400, [int]$client.Window))
        $msg = New-WufwWsTrafficMessage -Summary $clientSummary -Sparkline @($sparkBuffer.ToArray()) `
            -EffectiveSeconds $clientWindow -Beacons @($Shared.Beacons) -CapHit ($buffer.Count -ge $bufferCap) `
            -HistoryPaused ([bool]$Shared.HistoryPaused)
        Send-WufwWsMessage -Client $client -Message $msg
    }

    # Broadcast state
    if ($state) {
        $drift = $null
        try {
            if ($Shared.Elevated -and (Get-Command -Name 'Test-WufwDrift' -ErrorAction SilentlyContinue)) {
                $drift = [bool](Test-WufwDrift -State $state)
            }
        } catch { $drift = $null }
        $tmpRules = @(ConvertTo-WufwDashboardTemporary -State $state -Now $now)
        $stateMsg = [ordered]@{
            type = 'state'
            ts   = ($now.ToString('o'))
            data = [ordered]@{
                active     = [bool]$state.enabled
                defaults   = $state.defaults
                logging    = "$($state.logging)"
                drift      = $drift
                generation = [int]$state.generation
                temporary  = $tmpRules
                elevated   = [bool]$Shared.Elevated
                logAccessible = [bool]$Shared.LogAccessible
            }
        }
        Send-WufwWsBroadcast -Shared $Shared -Message ($stateMsg | ConvertTo-Json -Depth 8 -Compress)
    }

    # Broadcast alerts (shape minúsculo para o frontend)
    foreach ($alert in $alerts) {
        $kind = "$($alert.Type)"
        if (-not $kind) { $kind = "$($alert.type)" }
        $sev = switch ($kind.ToLowerInvariant()) {
            'portscan'   { 'critical' }
            'bruteforce' { 'warning' }
            'newsource'  { 'info' }
            default      { 'warning' }
        }
        # A identidade do alerta é o INCIDENTE, não a contagem do momento. O id
        # incluía $alert.Text, que carrega o contador ("(23 bloqueios TCP…)") e
        # muda a cada tick de 2s: o frontend deduplica por id, então um único
        # atacante gerava um card novo a cada tick e, com o corte em 50, expulsa
        # do painel a varredura de OUTRA origem — justamente durante o ataque.
        # Mesma chave que Get-WufwHistory já usa para colapsar episódios.
        $alertPort = "$($alert.Port)"; if (-not $alertPort) { $alertPort = "$($alert.port)" }
        $alertSource = if ($alert.Source) { "$($alert.Source)" } else { "$($alert.source)" }
        $shapedAlert = [ordered]@{
            id       = "$kind|$alertSource|$alertPort"
            kind     = $kind.ToLowerInvariant()
            type     = $kind.ToLowerInvariant()
            source   = $alertSource
            port     = $alertPort
            text     = if ($alert.Text) { "$($alert.Text)" } else { "$($alert.text)" }
            evidence = if ($null -ne $alert.Evidence) { $alert.Evidence } else { $alert.evidence }
            severity = $sev
            ttlSeconds = 120
        }
        $alertMsg = [ordered]@{
            type = 'alert'
            ts   = ($now.ToString('o'))
            data = $shapedAlert
        }
        Send-WufwWsBroadcast -Shared $Shared -Message ($alertMsg | ConvertTo-Json -Depth 6 -Compress)
    }

    # Context / blindspots — só reenvia quando muda
    if ("$contextLine" -ne "$($Shared._lastContext)") {
        $Shared._lastContext = $contextLine
        if ($contextLine) {
            Send-WufwWsBroadcast -Shared $Shared -Message (([ordered]@{
                type = 'context'; ts = ($now.ToString('o')); data = $contextLine
            } | ConvertTo-Json -Compress))
        }
    }
    $blindKey = (@($blindSpots) -join '|')
    if ($blindKey -ne "$($Shared._lastBlind)") {
        $Shared._lastBlind = $blindKey
        Send-WufwWsBroadcast -Shared $Shared -Message (([ordered]@{
            type = 'blindspots'; ts = ($now.ToString('o')); data = @($blindSpots)
        } | ConvertTo-Json -Compress))
    }
}

# ---------------------------------------------------------------------------
# MAIN ENTRY POINT
# ---------------------------------------------------------------------------

function Start-WufwDashboard {
    <#
    .SYNOPSIS
        Inicia o servidor HTTP/WebSocket do dashboard WUFW.
    .PARAMETER Port
        Porta HTTP (default 8420).
    .PARAMETER NoOpen
        Se definido, nao abre o browser automaticamente.
    .PARAMETER AiEndpoint
        Endpoint do consultor IA (opcional).
    #>
    param([int]$Port = 8420, [switch]$NoOpen, [string]$AiEndpoint = $null)

    # Detect elevation
    $script:WufwDashboardElevated = Test-WufwAdmin

    # Create shared state
    $shared = New-WufwDashboardShared
    $shared.Elevated = $script:WufwDashboardElevated
    # Resolvido uma vez: trocar de fonte com o coletor em curso invalidaria a
    # janela e o offset do reader no meio do caminho.
    $fonte = Resolve-WufwDashboardSource
    $shared.Source = "$($fonte.Source)"
    $shared.SourceReason = "$($fonte.Reason)"
    $shared.EtwFlags = $fonte.EtwFlags
    $script:WufwDashboardShared = $shared

    # Public dir for static files
    $publicDir = Join-Path $script:DashboardDir 'public'

    # Initialize HttpListener
    $listener = [System.Net.HttpListener]::new()
    $prefix = "http://localhost:$Port/"
    try {
        $listener.Prefixes.Add($prefix)
        $listener.Start()
    }
    catch [System.Net.HttpListenerException] {
        Write-WufwError "a porta $Port ja esta em uso. Outro dashboard pode estar ativo."
        Write-WufwConsole "Use: wufw --dashboard --dashboard-port N (outra porta)" 'Yellow'
        Write-WufwConsole "Feche o processo na porta $Port e tente novamente." 'Yellow'
        $script:RequestedExitCode = 1
        return
    }
    catch {
        Write-WufwError "nao foi possivel iniciar o servidor HTTP: $($_.Exception.Message)"
        $script:RequestedExitCode = 1
        return
    }

    Write-WufwConsole "Dashboard WUFW v$($script:WufwVersion) iniciado em $prefix" 'Green'
    if (-not $script:WufwDashboardElevated) {
        Write-WufwConsole '  AVISO: sem elevacao — algumas funcionalidades estarao limitadas.' 'Yellow'
    }

    # Open browser unless suppressed
    if (-not $NoOpen) {
        try { Start-Process $prefix.TrimEnd('/') } catch { }
    }

    # Cleanup old history on start
    try {
        if (Get-Command -Name 'Remove-WufwHistoryOld' -ErrorAction SilentlyContinue) {
            Remove-WufwHistoryOld -KeepDays 30
        }
    } catch { }

    $lastCollectorRun = [DateTime]::MinValue
    $collectorInterval = [TimeSpan]::FromSeconds(2)

    Write-WufwConsole "  Aguardando conexoes em $prefix ..." 'Gray'
    Write-WufwConsole '  Pressione Ctrl+C para encerrar.' 'DarkGray'

    try {
        # Uma única task de accept pendente por vez. Re-criar GetContextAsync a
        # cada tick abandonava accepts completados pelo HTTP.sys e o cliente
        # ficava em hang eterno (request consumido, resposta nunca enviada).
        $ctxTask = $null
        while ($listener.IsListening) {
            if ($null -eq $ctxTask) {
                $ctxTask = $listener.GetContextAsync()
            }

            $waited = $false
            try { $waited = $ctxTask.Wait(200) } catch { $ctxTask = $null; continue }

            if ($waited -and $ctxTask.IsCompleted -and -not $ctxTask.IsFaulted -and -not $ctxTask.IsCanceled) {
                try {
                    $context = $ctxTask.Result
                }
                catch {
                    $ctxTask = $null
                    continue
                }
                $ctxTask = $null
                try {
                    Invoke-WufwDashboardRoute -Context $context -Shared $shared -PublicDir $publicDir -AiEndpoint $AiEndpoint
                }
                catch {
                    Write-WufwConsole "  Erro no request: $($_.Exception.Message)" 'DarkGray'
                }
            }
            elseif ($ctxTask.IsFaulted -or $ctxTask.IsCanceled) {
                $ctxTask = $null
            }

            # Finaliza workers do consultor sem bloquear HTTP, WS ou coletor.
            try { Complete-WufwAdvisorJobs -Shared $shared } catch { }

            # Poll WebSocket receives (nao bloqueia o loop HTTP)
            try { Receive-WufwWsClients -Shared $shared -AiEndpoint $AiEndpoint } catch { }

            # Run collector every 2 seconds
            $now = [DateTime]::UtcNow
            if (($now - $lastCollectorRun) -ge $collectorInterval) {
                $lastCollectorRun = $now
                try {
                    Invoke-WufwDashboardTick -Shared $shared
                }
                catch {
                    Write-WufwConsole "  Erro no coletor: $($_.Exception.Message)" 'DarkGray'
                }
            }
        }
    }
    finally {
        Write-WufwConsole "`nEncerrando dashboard..." 'Yellow'

        try { $listener.Stop() } catch { }
        try { $listener.Close() } catch { }
        try { Stop-WufwAdvisorJobs -Shared $shared } catch { }

        foreach ($client in @($shared.Clients.Values)) {
             $cts = $null
             try {
                 if ($client.Socket.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                     # Sem prazo, um cliente travado impediria o encerramento.
                     $cts = [System.Threading.CancellationTokenSource]::new($script:WufwWsSendTimeoutMs)
                     [void]$client.Socket.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'Servidor encerrando', $cts.Token).GetAwaiter().GetResult()
                 }
             }
             catch { try { $client.Socket.Abort() } catch { } }
             finally { if ($cts) { $cts.Dispose() } }
         }
         $shared.Clients.Clear()

        try {
            if ($script:WufwNotifyIcon) {
                $script:WufwNotifyIcon.Visible = $false
                $script:WufwNotifyIcon.Dispose()
                $script:WufwNotifyIcon = $null
            }
        } catch { }

        $sess = $shared.Session
        Write-WufwConsole "  Sessao: $($sess.Total) eventos, $($sess.Allowed) allow, $($sess.Dropped) drop, $($sess.Lost) perdidos" 'Gray'
    }
}
