#requires -Version 7.2
<#
.SYNOPSIS
    Camada compartilhada de contexto somente leitura do WUFW.
.DESCRIPTION
    Fornece os mesmos retratos e consultas estruturadas para Dashboard,
    Consultor e MCP. Nenhuma função deste módulo altera regras ou políticas.
#>

if (-not $script:WufwContextRedactionSalt) {
    $script:WufwContextRedactionSalt = [Convert]::ToHexString(
        [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
    )
}

function ConvertTo-WufwContextMap {
    param($Value)
    if ($null -eq $Value) { return @{} }
    if ($Value -is [Collections.IDictionary]) { return $Value }
    $map = [ordered]@{}
    foreach ($p in @($Value.PSObject.Properties)) { $map[$p.Name] = $p.Value }
    return $map
}

function Get-WufwContextPseudonym {
    param([string]$Value, [string]$Kind = 'valor')
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    $bytes = [Text.Encoding]::UTF8.GetBytes("$($script:WufwContextRedactionSalt)|$Kind|$Value")
    $hash = [Security.Cryptography.SHA256]::HashData($bytes)
    return "<$Kind-$([Convert]::ToHexString($hash).Substring(0, 8).ToLowerInvariant())>"
}

function Protect-WufwContextString {
    param([string]$Value, [string]$Field = '', [string[]]$AllowedValues = @())
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    if ($Value -in @($AllowedValues)) { return $Value }

    $fieldLower = "$Field".ToLowerInvariant()
    $safeLiterals = @(
        'any','all','in','out','incoming','outgoing','allow','deny','reject',
        'tcp','udp','icmp','icmpv4','icmpv6','file','etw','unknown','local'
    )
    if ($Value.ToLowerInvariant() -in $safeLiterals) { return $Value }

    if ($fieldLower -match '^(src|dst|from|to|ip|address|hostname|host)$') {
        $candidate = "$Value".Split('/')[0]
        $parsedAddress = $null
        $kind = if ([Net.IPAddress]::TryParse($candidate, [ref]$parsedAddress)) { 'ip' } else { 'host' }
        return Get-WufwContextPseudonym -Value $Value -Kind $kind
    }
    if ($fieldLower -match '^(app|application|path|program|process)$') {
        $leaf = $null
        try { $leaf = [IO.Path]::GetFileName($Value) } catch { }
        if ($leaf) { return "<aplicativo:$leaf>" }
        return Get-WufwContextPseudonym -Value $Value -Kind 'aplicativo'
    }
    if ($fieldLower -eq 'comment') {
        return '<comentário-redigido>'
    }

    # Endereços IPv4 podem aparecer dentro da representação textual de regras,
    # alertas e fluxos. Mantém correlação sem revelar o valor real.
    $redacted = [regex]::Replace(
        $Value,
        '(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])',
        { param($m)
            if ($m.Value -in @($AllowedValues)) { $m.Value }
            else { Get-WufwContextPseudonym -Value $m.Value -Kind 'ip' }
        }
    )
    # O texto renderizado de regras também pode conter IPv6. Captura candidatos
    # com dois ou mais ":" e só substitui quando IPAddress confirma o endereço,
    # evitando confundir horários ou pares de portas com um IP.
    $redacted = [regex]::Replace(
        $redacted,
        '(?<![0-9A-Fa-f:])\[?[0-9A-Fa-f:]*:[0-9A-Fa-f:]+\]?(?:/\d{1,3})?(?![0-9A-Fa-f:])',
        { param($m)
            $raw = $m.Value
            $candidate = $raw.TrimStart('[').TrimEnd(']')
            $addressOnly = ($candidate -split '/', 2)[0]
            $parsedAddress = $null
            if (-not [Net.IPAddress]::TryParse($addressOnly, [ref]$parsedAddress) -or
                $parsedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) {
                return $raw
            }
            if ($raw -in @($AllowedValues) -or $candidate -in @($AllowedValues) -or $addressOnly -in @($AllowedValues)) {
                return $raw
            }
            return Get-WufwContextPseudonym -Value $candidate -Kind 'ip'
        }
    )
    # Caminhos Windows carregam usuário, estrutura do host e nomes privados.
    $redacted = [regex]::Replace(
        $redacted,
        '(?i)\b[A-Z]:\\[^\r\n|;,]+',
        { param($m)
            $leaf = try { [IO.Path]::GetFileName($m.Value.Trim()) } catch { $null }
            if ($leaf) { "<caminho:$leaf>" } else { '<caminho-redigido>' }
        }
    )
    return $redacted
}

function Protect-WufwContextData {
    param(
        $Data,
        [ValidateSet('summary','redacted','full-local')][string]$Privacy = 'redacted',
        [string]$Field = '',
        [string[]]$AllowedValues = @()
    )
    if ($Privacy -eq 'full-local' -or $null -eq $Data) { return $Data }
    if ($Data -is [string]) { return Protect-WufwContextString -Value $Data -Field $Field -AllowedValues $AllowedValues }
    if ($Data -is [ValueType]) { return $Data }
    if ($Data -is [Collections.IDictionary]) {
        $out = [ordered]@{}
        foreach ($key in @($Data.Keys)) {
            $out["$key"] = Protect-WufwContextData -Data $Data[$key] -Privacy $Privacy -Field "$key" -AllowedValues $AllowedValues
        }
        return $out
    }
    if ($Data -is [Collections.IEnumerable]) {
        $array = @($Data | ForEach-Object { Protect-WufwContextData -Data $_ -Privacy $Privacy -Field $Field -AllowedValues $AllowedValues })
        Write-Output -NoEnumerate $array
        return
    }
    $obj = [ordered]@{}
    foreach ($p in @($Data.PSObject.Properties)) {
        $obj[$p.Name] = Protect-WufwContextData -Data $p.Value -Privacy $Privacy -Field $p.Name -AllowedValues $AllowedValues
    }
    return $obj
}

function Get-WufwContextCoverage {
    param($Shared = $null, $State = $null)
    if (-not $State) { try { $State = Get-WufwState } catch { } }
    $source = 'file'; $sourceReason = $null; $etwFlags = $null
    $elevated = $false; $logAccessible = $null; $historyPaused = $null
    $blindSpots = @()

    if ($Shared) {
        $source = "$($Shared.Source)"
        $sourceReason = "$($Shared.SourceReason)"
        $etwFlags = $Shared.EtwFlags
        $elevated = [bool]$Shared.Elevated
        $logAccessible = [bool]$Shared.LogAccessible
        $historyPaused = [bool]$Shared.HistoryPaused
        $blindSpots = @($Shared.BlindSpots)
    }
    else {
        try { $elevated = [bool](Test-WufwAdmin) } catch { }
        if (Get-Command -Name 'Resolve-WufwDashboardSource' -ErrorAction SilentlyContinue) {
            try {
                $plan = Resolve-WufwDashboardSource
                $source = "$($plan.Source)"
                $sourceReason = "$($plan.Reason)"
                $etwFlags = $plan.EtwFlags
            } catch { }
        }
        if (Get-Command -Name 'Get-WufwMonitorBlindSpots' -ErrorAction SilentlyContinue) {
            try { $blindSpots = @(Get-WufwMonitorBlindSpots -Source $source -State $State -EtwFlags $etwFlags) } catch { }
        }
    }

    $limitations = @(
        'ausência de eventos não prova ausência de tráfego quando a fonte está inacessível ou a auditoria está desativada'
        'o WUFW observa o host local; não substitui inventário ou IDS de toda a rede'
        'atribuição de processo exige telemetria ETW/WFP de sucesso habilitada'
    )
    if (-not $Shared) {
        $limitations += 'alertas ao vivo e buffer incremental exigem Dashboard ativo; histórico persistido continua disponível'
    }

    return [ordered]@{
        elevated       = $elevated
        telemetrySource = $source
        sourceReason   = $sourceReason
        etwFlags       = $etwFlags
        logAccessible  = $logAccessible
        historyPaused  = $historyPaused
        blindSpots     = @($blindSpots)
        limitations    = $limitations
    }
}

function New-WufwContextEnvelope {
    param(
        [string]$Tool,
        $Data,
        [string]$Privacy,
        $Shared = $null,
        $State = $null,
        [bool]$Truncated = $false,
        $NextOffset = $null,
        [string[]]$AllowedValues = @()
    )
    if (-not $State) { try { $State = Get-WufwState } catch { } }
    $coverage = Get-WufwContextCoverage -Shared $Shared -State $State
    return [ordered]@{
        schemaVersion  = 1
        tool           = $Tool
        generatedAt    = [DateTimeOffset]::UtcNow.ToString('o')
        stateGeneration = if ($State) { [int]$State.generation } else { $null }
        privacy        = $Privacy
        coverage       = Protect-WufwContextData -Data $coverage -Privacy $Privacy -AllowedValues $AllowedValues
        truncated      = $Truncated
        nextOffset     = $NextOffset
        data           = Protect-WufwContextData -Data $Data -Privacy $Privacy -AllowedValues $AllowedValues
    }
}

function Get-WufwContextEntries {
    param($Shared = $null, [int]$MaxEvents = 5000)
    if ($Shared -and $Shared.Buffer) {
        try { return @($Shared.Buffer.ToArray()) } catch { return @($Shared.Buffer) }
    }
    if (Get-Command -Name 'Read-WufwDashboardLogTail' -ErrorAction SilentlyContinue) {
        $source = if ($Shared -and $Shared.Source) { "$($Shared.Source)" } else { 'file' }
        if (-not $Shared -and (Get-Command -Name 'Resolve-WufwDashboardSource' -ErrorAction SilentlyContinue)) {
            try { $source = "$((Resolve-WufwDashboardSource).Source)" } catch { }
        }
        try { return @(Read-WufwDashboardLogTail -Source $source -MaxEvents $MaxEvents) } catch { }
    }
    return @()
}

function Select-WufwContextEntries {
    param($Entries, $Arguments)
    $args = ConvertTo-WufwContextMap $Arguments
    $selected = @($Entries)
    $window = 0
    if ($args.Contains('windowSeconds')) {
        $window = [Math]::Max(5, [Math]::Min(86400, [int]$args.windowSeconds))
    }
    if ($window -gt 0) {
        $cutoff = [DateTimeOffset]::UtcNow.AddSeconds(-$window)
        $selected = @($selected | Where-Object { $_.Time -and ([DateTimeOffset]$_.Time) -ge $cutoff })
    }
    $filter = @{
        Action=$null;PortRanges=$null;Protocols=$null;FromSet=$null;ToSet=$null
    }
    $action = "$($args.action)".ToUpperInvariant()
    if ($action -in @('ALLOW','DROP')) { $filter.Action = $action }
    if ($args.port) { $filter.PortRanges = @(ConvertFrom-WufwPortSpec "$($args.port)") }
    if ($args.proto) {
        $filter.Protocols = @(foreach ($p in @("$($args.proto)" -split ',')) {
            Normalize-WufwLogProtocol $p.Trim()
        })
    }
    if ($args.from) { $filter.FromSet = ConvertFrom-WufwAddressSpec "$($args.from)" }
    if ($args.to) { $filter.ToSet = ConvertFrom-WufwAddressSpec "$($args.to)" }
    if ($filter.Action -or $filter.PortRanges -or $filter.Protocols -or $filter.FromSet -or $filter.ToSet) {
        $selected = @($selected | Where-Object { Test-WufwLogFilter $_ $filter })
    }
    return @($selected)
}

function ConvertTo-WufwContextLogRow {
    param($Entry)
    return [ordered]@{
        ts      = if ($Entry.Time) { try { ([DateTimeOffset]$Entry.Time).ToString('o') } catch { "$($Entry.Time)" } } else { $null }
        action  = "$($Entry.Action)"
        proto   = "$(Normalize-WufwLogProtocol $Entry.Protocol)"
        src     = "$($Entry.SrcIp)"
        srcPort = "$($Entry.SrcPort)"
        dst     = "$($Entry.DstIp)"
        dstPort = "$($Entry.DstPort)"
        dir     = "$($Entry.Path)"
        size    = "$($Entry.Size)"
        app     = "$($Entry.Application)"
    }
}

function Get-WufwContextRuleRows {
    param($State)
    $rows = @()
    $index = 0
    foreach ($r in @($State.rules)) {
        $index++
        $rows += [ordered]@{
            index     = $index
            id        = "$($r.id)"
            text      = $(try { ConvertTo-WufwRuleString $r } catch { "$r" })
            action    = "$($r.action)"
            direction = "$($r.direction)"
            protocol  = $(if ($r.proto) { "$($r.proto)" } else { 'any' })
            port      = $(if ($r.toPort) { "$($r.toPort)" } else { 'any' })
            fromPort  = $(if ($r.fromPort) { "$($r.fromPort)" } else { $null })
            from      = $(if ($r.from) { "$($r.from)" } else { 'any' })
            to        = $(if ($r.to) { "$($r.to)" } else { 'any' })
            profile   = $(if ($r.profile) { "$($r.profile)" } else { 'any' })
            iface     = $(if ($r.iface) { "$($r.iface)" } else { $null })
            interfaceType = $(if ($r.interfaceType) { "$($r.interfaceType)" } else { 'any' })
            log       = $(if ($r.log) { "$($r.log)" } else { 'none' })
            app       = $(if ($r.app) { "$($r.app)" } else { $null })
            program   = $(if ($r.program) { "$($r.program)" } else { $null })
            service   = $(if ($r.service) { "$($r.service)" } else { $null })
            comment   = $(if ($r.comment) { "$($r.comment)" } else { $null })
            expiresAt = $(if ($r.expiresAt) { "$($r.expiresAt)" } else { $null })
        }
    }
    return @($rows)
}

function Invoke-WufwContextDoctor {
    $oldResult = $script:ResultData
    $oldExitCode = $script:RequestedExitCode
    $oldQuiet = $script:Opt.Quiet
    $oldWarnings = @($script:Warnings.ToArray())
    try {
        $script:Opt.Quiet = $true
        Invoke-WufwDoctor
        return $script:ResultData
    }
    finally {
        $script:ResultData = $oldResult
        $script:RequestedExitCode = $oldExitCode
        $script:Opt.Quiet = $oldQuiet
        $script:Warnings.Clear()
        foreach ($w in $oldWarnings) { [void]$script:Warnings.Add($w) }
    }
}

function Get-WufwContextToolDefinitions {
    $privacyProperty = @{
        type = 'string'; enum = @('summary','redacted','full-local')
        description = 'Nível solicitado; nunca pode exceder o máximo autorizado pelo servidor.'
    }
    $pagination = @{
        offset = @{ type = 'integer'; minimum = 0; maximum = 100000 }
        limit  = @{ type = 'integer'; minimum = 1; maximum = 1000 }
    }
    return @(
        [ordered]@{ name='get_status'; description='Estado efetivo do WUFW, padrões, logging, drift, geração e cobertura de telemetria.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='list_rules'; description='Lista paginada de todas as regras declaradas, incluindo escopos e expiração.'; inputSchema=@{type='object';properties=@{offset=$pagination.offset;limit=$pagination.limit;privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_audit'; description='Auditoria estrutural profunda: duplicatas, sombreamento, órfãs, temporárias e pressão de fragmentos.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_doctor'; description='Diagnóstico somente leitura de configuração, integração com Defender e condições operacionais.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_exposure'; description='Portas em escuta, processos associados e classificação de exposição/proteção.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='query_traffic'; description='Resumo agregado do tráfego por janela e filtros, incluindo fluxos, origens, destinos, portas, protocolos e apps.'; inputSchema=@{type='object';properties=@{
            windowSeconds=@{type='integer';minimum=5;maximum=86400};action=@{type='string';enum=@('ALLOW','DROP')}
            port=@{type='string';maxLength=32};proto=@{type='string';maxLength=16};from=@{type='string';maxLength=128};to=@{type='string';maxLength=128}
            top=@{type='integer';minimum=1;maximum=50};privacy=$privacyProperty
        };additionalProperties=$false} }
        [ordered]@{ name='query_logs'; description='Eventos recentes paginados e filtráveis do mesmo domínio de telemetria do Dashboard.'; inputSchema=@{type='object';properties=@{
            windowSeconds=@{type='integer';minimum=5;maximum=86400};action=@{type='string';enum=@('ALLOW','DROP')}
            port=@{type='string';maxLength=32};proto=@{type='string';maxLength=16};from=@{type='string';maxLength=128};to=@{type='string';maxLength=128}
            offset=$pagination.offset;limit=$pagination.limit;privacy=$privacyProperty
        };additionalProperties=$false} }
        [ordered]@{ name='get_history'; description='Histórico agregado e paginado, principais origens/portas e incidentes para 24h, 7d ou 30d.'; inputSchema=@{type='object';properties=@{range=@{type='string';enum=@('24h','7d','30d')};offset=$pagination.offset;limit=@{type='integer';minimum=1;maximum=500};privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_posture_changes'; description='Mudanças de postura, listeners e proteção comparadas ao baseline histórico.'; inputSchema=@{type='object';properties=@{range=@{type='string';enum=@('24h','7d','30d')};privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_alerts'; description='Alertas ao vivo, configuração de detecção e candidatos a beacon disponíveis no Dashboard.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
        [ordered]@{ name='get_capabilities'; description='Cobertura, fonte, pontos cegos, limites e catálogo de dados disponível ao Consultor.'; inputSchema=@{type='object';properties=@{privacy=$privacyProperty};additionalProperties=$false} }
    )
}

function Resolve-WufwContextPrivacy {
    param([string]$Requested, [ValidateSet('summary','redacted','full-local')][string]$Maximum = 'redacted')
    $rank = @{ summary=0; redacted=1; 'full-local'=2 }
    $wanted = if ($rank.ContainsKey("$Requested")) { "$Requested" } else { $Maximum }
    if ($rank[$wanted] -gt $rank[$Maximum]) { return $Maximum }
    return $wanted
}

function Assert-WufwContextArguments {
    param([string]$Name, $Arguments)
    $args = ConvertTo-WufwContextMap $Arguments
    $common = @('privacy')
    $allowed = switch ($Name) {
        'list_rules'         { @('offset','limit') + $common }
        'query_traffic'      { @('windowSeconds','action','port','proto','from','to','top') + $common }
        'query_logs'         { @('windowSeconds','action','port','proto','from','to','offset','limit') + $common }
        'get_history'        { @('range','offset','limit') + $common }
        'get_posture_changes'{ @('range') + $common }
        default              { $common }
    }
    foreach ($key in @($args.Keys)) {
        if ("$key" -notin $allowed) { throw "argumento desconhecido '$key' para $Name." }
    }
    if ($args.privacy -and "$($args.privacy)" -notin @('summary','redacted','full-local')) {
        throw "privacy inválida para $Name."
    }
    foreach ($spec in @(
        @('offset',0,100000), @('limit',1,1000),
        @('windowSeconds',5,86400), @('top',1,50)
    )) {
        $field = $spec[0]
        if (-not $args.Contains($field)) { continue }
        $number = 0L
        if (-not [long]::TryParse("$($args[$field])", [ref]$number) -or $number -lt $spec[1] -or $number -gt $spec[2]) {
            throw "$field fora do intervalo $($spec[1])..$($spec[2])."
        }
    }
    if ($Name -eq 'get_history' -and $args.limit -and [int]$args.limit -gt 500) {
        throw 'limit de histórico não pode exceder 500.'
    }
    if ($args.action -and "$($args.action)".ToUpperInvariant() -notin @('ALLOW','DROP')) {
        throw 'action precisa ser ALLOW ou DROP.'
    }
    if ($args.range -and "$($args.range)" -notin @('24h','7d','30d')) {
        throw 'range precisa ser 24h, 7d ou 30d.'
    }
    foreach ($field in @('port','proto','from','to')) {
        if ($args[$field] -and "$($args[$field])".Length -gt $(if ($field -in @('from','to')) { 128 } else { 32 })) {
            throw "$field excede o limite permitido."
        }
    }
}

function Invoke-WufwContextTool {
    param(
        [Parameter(Mandatory)][string]$Name,
        $Arguments = @{},
        $Shared = $null,
        [ValidateSet('summary','redacted','full-local')][string]$MaximumPrivacy = 'redacted',
        [string[]]$AllowedSensitiveValues = @()
    )
    $definitions = @(Get-WufwContextToolDefinitions)
    if ($Name -notin @($definitions.name)) { throw "ferramenta de contexto desconhecida: '$Name'." }
    $args = ConvertTo-WufwContextMap $Arguments
    Assert-WufwContextArguments -Name $Name -Arguments $args
    $privacy = Resolve-WufwContextPrivacy -Requested "$($args.privacy)" -Maximum $MaximumPrivacy
    $state = $null
    try { $state = Get-WufwState } catch { }

    switch ($Name) {
        'get_status' {
            $drift = $null
            if ($state -and (Test-WufwAdmin)) { try { $drift = [bool](Test-WufwDrift $state) } catch { } }
            $temps = if ($state) { @(Get-WufwTemporaryRules $state) } else { @() }
            $data = [ordered]@{
                active=$(if($state){[bool]$state.enabled}else{$false});defaults=$(if($state){$state.defaults}else{$null});logging=$(if($state){"$($state.logging)"}else{$null})
                generation=if($state){[int]$state.generation}else{0};drift=$drift
                declaredRules=if($state){@($state.rules).Count}else{0};temporaryRules=$temps.Count
            }
            return New-WufwContextEnvelope -Tool $Name -Data $data -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'list_rules' {
            $all = if ($state) { @(Get-WufwContextRuleRows $state) } else { @() }
            $offset = [Math]::Max(0, [int]$args.offset)
            $limit = if ($args.limit) { [Math]::Max(1, [Math]::Min(1000, [int]$args.limit)) } else { 100 }
            $page = @($all | Select-Object -Skip $offset -First $limit)
            if ($privacy -eq 'summary') {
                $page = @($page | Group-Object action,direction,protocol | ForEach-Object {
                    [ordered]@{ group=$_.Name; count=$_.Count }
                })
            }
            $next = if ($offset + $limit -lt $all.Count) { $offset + $limit } else { $null }
            return New-WufwContextEnvelope -Tool $Name -Data ([ordered]@{total=$all.Count;offset=$offset;items=$page}) -Privacy $privacy -Shared $Shared -State $state -Truncated:($null-ne$next) -NextOffset $next -AllowedValues $AllowedSensitiveValues
        }
        'get_audit' {
            $audit = $null
            if ($state) { try { $audit = Get-WufwDeepAudit $state } catch { } }
            if ($privacy -eq 'summary' -and $audit) {
                $declared = $audit.declared
                $audit = [ordered]@{
                    generatedAt=$audit.generatedAt
                    declared=[ordered]@{
                        rules=[int]$declared.rules;compiledRules=[int]$declared.compiledRules
                        duplicates=@($declared.duplicates).Count;shadowed=@($declared.shadowed).Count
                        orphanedPrograms=@($declared.orphanedPrograms).Count
                        orphanedServices=@($declared.orphanedServices).Count
                        expired=@($declared.expired).Count
                    }
                    temporary=[ordered]@{count=[int]$audit.temporary.count;taskInstalled=[bool]$audit.temporary.taskInstalled}
                    learningStatus="$($audit.learning.status)"
                    external=[ordered]@{
                        inspected=[bool]$audit.external.inspected
                        blockRules=[int]$audit.external.blockRules
                        gpoOrMdmRules=[int]$audit.external.gpoOrMdmRules
                    }
                    issues=@($audit.issues | Select-Object type,severity,count)
                }
            }
            return New-WufwContextEnvelope -Tool $Name -Data $audit -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'get_doctor' {
            $doctor = $null
            try { $doctor = Invoke-WufwContextDoctor } catch { $doctor = [ordered]@{unavailable=$true;reason=$_.Exception.Message} }
            if ($privacy -eq 'summary' -and $doctor -and -not $doctor.unavailable) {
                $doctor = [ordered]@{
                    healthy=[bool]$doctor.healthy;errors=[int]$doctor.errors;warnings=[int]$doctor.warnings
                    checks=@($doctor.checks | Select-Object name,status,fixable)
                }
            }
            return New-WufwContextEnvelope -Tool $Name -Data $doctor -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'get_exposure' {
            $exposure = $null
            try { $exposure = Get-WufwExposureReport -State $state } catch { $exposure = [ordered]@{unavailable=$true;reason=$_.Exception.Message} }
            if ($privacy -eq 'summary' -and $exposure) {
                $exposure = [ordered]@{generatedAt=$exposure.generatedAt;defaultIncoming=$exposure.defaultIncoming;counts=$exposure.counts}
            }
            return New-WufwContextEnvelope -Tool $Name -Data $exposure -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'query_traffic' {
            $entries = @(Select-WufwContextEntries -Entries (Get-WufwContextEntries -Shared $Shared) -Arguments $args)
            $top = if ($args.top) { [Math]::Max(1, [Math]::Min(50, [int]$args.top)) } else { 20 }
            $sum = Get-WufwLogSummary -Entries $entries -Top $top -IncludeNoise:$true
            $rows = {
                param($inputRows)
                if (Get-Command -Name 'ConvertTo-WufwDashboardRows' -ErrorAction SilentlyContinue) {
                    return @(ConvertTo-WufwDashboardRows $inputRows)
                }
                return @($inputRows)
            }
            $data = [ordered]@{
                total=[int]$sum.Total;allowed=[int]$sum.Allowed;dropped=[int]$sum.Dropped
                lost=[int]$sum.Lost;noise=[int]$sum.Noise
                inbound=$sum.In;outbound=$sum.Out;flowCount=[int]$sum.FlowCount;noPortCount=[int]$sum.NoPortCount
                topFlows=@(& $rows $sum.TopFlows);topSources=@(& $rows $sum.TopSources)
                topDestinations=@(& $rows $sum.TopDestinations);topPorts=@(& $rows $sum.TopPorts)
                topProtocols=@(& $rows $sum.TopProtocols);topApps=@(& $rows $sum.TopApps)
            }
            if ($privacy -eq 'summary') {
                $data.Remove('topFlows'); $data.Remove('topSources'); $data.Remove('topDestinations'); $data.Remove('topApps')
            }
            return New-WufwContextEnvelope -Tool $Name -Data $data -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'query_logs' {
            $entries = @(Select-WufwContextEntries -Entries (Get-WufwContextEntries -Shared $Shared) -Arguments $args)
            $offset = [Math]::Max(0, [int]$args.offset)
            $limit = if ($args.limit) { [Math]::Max(1, [Math]::Min(1000, [int]$args.limit)) } else { 100 }
            $start = [Math]::Max(0, $entries.Count - $offset - $limit)
            $take = [Math]::Max(0, [Math]::Min($limit, $entries.Count - $offset))
            $page = @()
            if ($take -gt 0) {
                $page = @($entries | Select-Object -Skip $start -First $take | ForEach-Object { ConvertTo-WufwContextLogRow $_ })
            }
            if ($privacy -eq 'summary') {
                $grouped = @($page | Group-Object action,proto,dstPort | ForEach-Object { [ordered]@{group=$_.Name;count=$_.Count} })
                $page = $grouped
            }
            $next = if ($start -gt 0) { $offset + $limit } else { $null }
            return New-WufwContextEnvelope -Tool $Name -Data ([ordered]@{matched=$entries.Count;offset=$offset;items=$page}) -Privacy $privacy -Shared $Shared -State $state -Truncated:($null-ne$next) -NextOffset $next -AllowedValues $AllowedSensitiveValues
        }
        'get_history' {
            $range = if ("$($args.range)" -in @('24h','7d','30d')) { "$($args.range)" } else { '24h' }
            $history = try { Get-WufwHistory -Range $range } catch { [ordered]@{range=$range;unavailable=$true;reason=$_.Exception.Message} }
            $offset = [Math]::Max(0, [int]$args.offset)
            $limit = if ($args.limit) { [Math]::Max(1, [Math]::Min(500, [int]$args.limit)) } else { 200 }
            $buckets = @($history.buckets)
            $page = @($buckets | Select-Object -Skip $offset -First $limit)
            $next = if ($offset + $limit -lt $buckets.Count) { $offset + $limit } else { $null }
            $alerts = @($history.alerts)
            $data = [ordered]@{
                range=$range;totalBuckets=$buckets.Count;offset=$offset;buckets=$page
                topSources=@($history.topSources);topPorts=@($history.topPorts)
                alertCount=$alerts.Count;alerts=@($alerts | Select-Object -First 100)
            }
            if ($privacy -eq 'summary') {
                $data.Remove('topSources')
                $data.Remove('alerts')
            }
            return New-WufwContextEnvelope -Tool $Name -Data $data -Privacy $privacy -Shared $Shared -State $state -Truncated:($null-ne$next) -NextOffset $next -AllowedValues $AllowedSensitiveValues
        }
        'get_posture_changes' {
            $range = if ("$($args.range)" -in @('24h','7d','30d')) { "$($args.range)" } else { '24h' }
            $posture = try { Compare-WufwPosture -Range $range } catch { [ordered]@{range=$range;unavailable=$true;reason=$_.Exception.Message} }
            if ($privacy -eq 'summary' -and $posture -and -not $posture.unavailable) {
                $posture = [ordered]@{
                    range=$range;hasBaseline=[bool]$posture.hasBaseline;changeCount=[int]$posture.changeCount
                    changes=@($posture.changes | Group-Object type,severity | ForEach-Object {
                        [ordered]@{group=$_.Name;count=$_.Count}
                    })
                }
            }
            return New-WufwContextEnvelope -Tool $Name -Data $posture -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'get_alerts' {
            $settings = try { Get-WufwAlertConfig } catch { $null }
            $liveAlerts = @()
            $beacons = @()
            if ($Shared) {
                $liveAlerts = @($Shared.Alerts)
                $beacons = @($Shared.Beacons)
            }
            $data = [ordered]@{
                live=$liveAlerts
                beacons=$beacons
                settings=$settings
            }
            if ($privacy -eq 'summary') {
                $data = [ordered]@{liveCount=$liveAlerts.Count;beaconCount=$beacons.Count;settings=$settings}
            }
            return New-WufwContextEnvelope -Tool $Name -Data $data -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
        'get_capabilities' {
            $data = [ordered]@{
                readOnly=$true
                availableTools=@($definitions | ForEach-Object { $_.name })
                dashboardParity=@('status','rules','audit','doctor','exposure','traffic','logs','history','posture','alerts','coverage')
                mutationTools=@()
            }
            return New-WufwContextEnvelope -Tool $Name -Data $data -Privacy $privacy -Shared $Shared -State $state -AllowedValues $AllowedSensitiveValues
        }
    }
}

function Get-WufwContextResourceDefinitions {
    return @(
        @{uri='wufw://status';name='Estado do WUFW';description='Estado, padrões, drift e cobertura';mimeType='application/json'}
        @{uri='wufw://rules';name='Regras declaradas';description='Primeira página das regras';mimeType='application/json'}
        @{uri='wufw://audit';name='Auditoria';description='Auditoria estrutural profunda';mimeType='application/json'}
        @{uri='wufw://doctor';name='Diagnóstico';description='Diagnóstico somente leitura';mimeType='application/json'}
        @{uri='wufw://exposure';name='Exposição';description='Listeners e classificação de exposição';mimeType='application/json'}
        @{uri='wufw://traffic';name='Tráfego recente';description='Resumo dos últimos 60 segundos';mimeType='application/json'}
        @{uri='wufw://history/24h';name='Histórico 24h';description='Histórico e incidentes das últimas 24 horas';mimeType='application/json'}
        @{uri='wufw://posture/24h';name='Mudanças de postura';description='Mudanças comparadas às últimas 24 horas';mimeType='application/json'}
        @{uri='wufw://alerts';name='Alertas';description='Alertas vivos e configuração';mimeType='application/json'}
        @{uri='wufw://capabilities';name='Cobertura e capacidades';description='Fontes, pontos cegos e catálogo';mimeType='application/json'}
    )
}

function Read-WufwContextResource {
    param([Parameter(Mandatory)][string]$Uri, $Shared = $null, [string]$MaximumPrivacy = 'redacted')
    switch -Regex ($Uri) {
        '^wufw://status/?$'       { return Invoke-WufwContextTool get_status @{} $Shared $MaximumPrivacy }
        '^wufw://rules/?$'        { return Invoke-WufwContextTool list_rules @{limit=100} $Shared $MaximumPrivacy }
        '^wufw://audit/?$'        { return Invoke-WufwContextTool get_audit @{} $Shared $MaximumPrivacy }
        '^wufw://doctor/?$'       { return Invoke-WufwContextTool get_doctor @{} $Shared $MaximumPrivacy }
        '^wufw://exposure/?$'     { return Invoke-WufwContextTool get_exposure @{} $Shared $MaximumPrivacy }
        '^wufw://traffic/?$'      { return Invoke-WufwContextTool query_traffic @{windowSeconds=60;top=20} $Shared $MaximumPrivacy }
        '^wufw://history/(24h|7d|30d)/?$' { return Invoke-WufwContextTool get_history @{range=$Matches[1]} $Shared $MaximumPrivacy }
        '^wufw://posture/(24h|7d|30d)/?$' { return Invoke-WufwContextTool get_posture_changes @{range=$Matches[1]} $Shared $MaximumPrivacy }
        '^wufw://alerts/?$'       { return Invoke-WufwContextTool get_alerts @{} $Shared $MaximumPrivacy }
        '^wufw://capabilities/?$' { return Invoke-WufwContextTool get_capabilities @{} $Shared $MaximumPrivacy }
        default { throw "recurso WUFW desconhecido: '$Uri'." }
    }
}
