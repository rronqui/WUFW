#requires -Version 7.2
<#
.SYNOPSIS
    Módulo do Consultor WUFW — configuração LLM persistida (DPAPI) e CLI advisor.
.DESCRIPTION
    Fornece funções para configurar, consultar e remover a configuração do
    consultor IA, com proteção DPAPI da chave de API. Também implementa o
    subcomando 'advisor' (set/show/clear) para a CLI.
#>

# ---------------------------------------------------------------------------
# DPAPI — carrega assembly se necessário
# ---------------------------------------------------------------------------

if (-not ([System.Management.Automation.PSTypeName]'Security.Cryptography.ProtectedData').Type) {
    try {
        Add-Type -AssemblyName System.Security -ErrorAction Stop
    } catch {
        # .NET 6+ on Windows: ProtectedData lives in its own assembly
        try {
            Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop
        } catch {
            # Will fail at runtime if DPAPI is truly unavailable
        }
    }
}

# ---------------------------------------------------------------------------
# Configuração do Consultor (advisor.json com DPAPI)
# ---------------------------------------------------------------------------

function Set-WufwAdvisorConfig {
    <#
    .SYNOPSIS
        Grava a configuração do consultor IA com chave cifrada via DPAPI.
    .PARAMETER Endpoint
        URL do endpoint OpenAI-compatible (obrigatório).
    .PARAMETER Key
        Chave de API em texto claro (será cifrada com DPAPI CurrentUser).
    .PARAMETER Model
        Nome do modelo (opcional).
    #>
    param([string]$Endpoint, [string]$Key, [string]$Model = $null)

    # Valida URL
    if (-not [uri]::IsWellFormedUriString($Endpoint, 'Absolute')) {
        throw "endpoint inválido: '$Endpoint'. Use uma URL completa (ex.: http://localhost:11434/v1)."
    }

    # Cifra key com DPAPI
    $bytes = [Text.Encoding]::UTF8.GetBytes($Key)
    $encrypted = [Security.Cryptography.ProtectedData]::Protect(
        $bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    $keyEncrypted = [Convert]::ToBase64String($encrypted)

    # Monta config
    $config = [ordered]@{
        version       = 1
        endpoint      = $Endpoint
        keyEncrypted  = $keyEncrypted
        model         = $Model
        configuredAt  = [DateTimeOffset]::UtcNow.ToString('o')
        configuredBy  = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    }

    # Escrita atômica (mesmo padrão de Set-WufwState)
    $dir = Split-Path -Parent $script:AdvisorPath
    if (-not (Test-Path -LiteralPath $dir)) {
        [void](New-Item -ItemType Directory -Path $dir -Force)
    }

    $tmp = "$($script:AdvisorPath).$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText(
            $tmp,
            ($config | ConvertTo-Json -Depth 6),
            [Text.UTF8Encoding]::new($false)
        )
        Move-Item -LiteralPath $tmp -Destination $script:AdvisorPath -Force -ErrorAction Stop
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    }

    # Protege ACL somente no store real (não em diretórios temporários de teste)
    if ($script:AdvisorPath -like "$env:ProgramData*") { try { Protect-WufwStoreAcl } catch { } }
}

function Get-WufwAdvisorConfig {
    <#
    .SYNOPSIS
        Lê a configuração do consultor IA de advisor.json.
    .OUTPUTS
        Hashtable com os campos da configuração, ou $null se não configurado.
    #>
    if (-not (Test-Path -LiteralPath $script:AdvisorPath)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $script:AdvisorPath -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        return (ConvertTo-WufwHashtable (ConvertFrom-Json $raw))
    } catch {
        throw "advisor.json corrompido: $($_.Exception.Message)"
    }
}

function Get-WufwAdvisorDecryptedKey {
    <#
    .SYNOPSIS
        Decifra e retorna a chave de API armazenada com DPAPI.
    .OUTPUTS
        String com a chave em texto claro, ou $null se não configurado.
    #>
    $config = Get-WufwAdvisorConfig
    if (-not $config -or -not $config.keyEncrypted) { return $null }
    $encrypted = [Convert]::FromBase64String($config.keyEncrypted)
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        $encrypted, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    return [Text.Encoding]::UTF8.GetString($bytes)
}

function Get-WufwAdvisorMaskedKey {
    <#
    .SYNOPSIS
        Retorna a chave mascarada para exibição segura (primeiros 7 chars + ****).
    .OUTPUTS
        String mascarada, ou $null se não configurado.
    #>
    $config = Get-WufwAdvisorConfig
    if (-not $config -or -not $config.keyEncrypted) { return $null }
    # DPAPI CurrentUser: decifrar falha se o advisor.json veio de outro usuário
    # ou máquina. Isso não pode derrubar 'advisor show' nem /api/advisor/config.
    $key = $null
    try { $key = Get-WufwAdvisorDecryptedKey } catch { return '**** (indecifrável para este usuário)' }
    if ([string]::IsNullOrEmpty($key) -or $key.Length -le 7) { return '****' }
    return $key.Substring(0, [Math]::Min(7, $key.Length)) + '****'
}

function Remove-WufwAdvisorConfig {
    <#
    .SYNOPSIS
        Remove o arquivo advisor.json.
    #>
    if (Test-Path -LiteralPath $script:AdvisorPath) {
        Remove-Item -LiteralPath $script:AdvisorPath -Force
    }
}

# ---------------------------------------------------------------------------
# Subcomando CLI: wufw advisor [set|show|clear]
# ---------------------------------------------------------------------------

function Invoke-WufwAdvisorCommand {
    <#
    .SYNOPSIS
        Processa o subcomando 'advisor' da CLI.
    .PARAMETER Tokens
        Array de tokens após 'advisor' (ex.: @('set', '--endpoint', 'http://...', '--key', 'sk-...')).
    #>
    param([string[]]$Tokens)

    $sub = if ($Tokens.Count) { $Tokens[0].ToLowerInvariant() } else { 'show' }

    switch ($sub) {
        'set' {
            $endpoint = $null; $key = $null; $model = $null; $i = 1
            while ($i -lt $Tokens.Count) {
                switch ($Tokens[$i].ToLowerInvariant()) {
                    '--endpoint' {
                        if (++$i -ge $Tokens.Count) { throw '--endpoint exige uma URL.' }
                        $endpoint = $Tokens[$i]
                    }
                    '--key' {
                        if (++$i -ge $Tokens.Count) { throw '--key exige a chave da API.' }
                        $key = $Tokens[$i]
                    }
                    '--model' {
                        if (++$i -ge $Tokens.Count) { throw '--model exige um nome.' }
                        $model = $Tokens[$i]
                    }
                    default { throw "opção desconhecida de advisor set: '$($Tokens[$i])'." }
                }
                $i++
            }
            if (-not $endpoint -or -not $key) {
                throw 'uso: wufw advisor set --endpoint URL --key CHAVE [--model NOME]'
            }
            Set-WufwAdvisorConfig -Endpoint $endpoint -Key $key -Model $model
            Set-WufwResultData ([ordered]@{ configured = $true; endpoint = $endpoint; model = $model })
            Write-Wufw "Consultor IA configurado: $endpoint" 'Green'
        }
        'show' {
            $config = Get-WufwAdvisorConfig
            if (-not $config) {
                Set-WufwResultData ([ordered]@{ configured = $false })
                Write-Wufw 'Consultor IA: não configurado. Use: wufw advisor set --endpoint URL --key CHAVE' 'DarkGray'
            } else {
                $masked = Get-WufwAdvisorMaskedKey
                Set-WufwResultData ([ordered]@{
                    configured   = $true
                    endpoint     = $config.endpoint
                    keyConfigured = $true
                    keyMasked    = $masked
                    model        = $config.model
                    configuredAt = $config.configuredAt
                })
                Write-Wufw "Consultor IA: configurado" 'Green'
                Write-Wufw "  Endpoint: $($config.endpoint)"
                Write-Wufw "  Key:      $masked (DPAPI, usuário atual)"
                if ($config.model) { Write-Wufw "  Modelo:   $($config.model)" }
                Write-Wufw "  Desde:    $($config.configuredAt)" 'DarkGray'
            }
        }
        'clear' {
            if (-not (Get-WufwAdvisorConfig)) {
                Write-Wufw 'Consultor IA: já não está configurado.' 'DarkGray'
                return
            }
            if (-not (Confirm-WufwAction 'Remover a configuração do Consultor IA?')) {
                Write-Wufw 'Operação cancelada.' 'Yellow'
                return
            }
            Remove-WufwAdvisorConfig
            Set-WufwResultData ([ordered]@{ configured = $false; cleared = $true })
            Write-Wufw 'Configuração do Consultor IA removida.' 'Yellow'
        }
        default {
            throw 'uso: wufw advisor set --endpoint URL --key CHAVE [--model NOME] | wufw advisor show | wufw advisor clear'
        }
    }
}

# ---------------------------------------------------------------------------
# Motor do Consultor — Expert System + LLM Adapter
# ---------------------------------------------------------------------------

function Invoke-WufwAdvisor {
    <#
    .SYNOPSIS
        Motor principal do Consultor WUFW — responde perguntas sobre o firewall.
    .DESCRIPTION
        Tenta LLM (se configurado) e cai para expert system offline.
        Retorna [ordered]@{ text; commands; tables; severity; source }
    .PARAMETER Message
        Pergunta do usuário em linguagem natural.
    .PARAMETER AiEndpoint
        URL do endpoint LLM (opcional; se omitido, tenta advisor.json).
    .PARAMETER AiKey
        Chave de API (opcional; se omitido, tenta decifrar de advisor.json).
    #>
    param([string]$Message, [string]$AiEndpoint = $null, [string]$AiKey = $null, [string]$AiModel = $null)

    if ([string]::IsNullOrWhiteSpace($Message)) { throw 'a pergunta do consultor não pode ser vazia.' }
    if ($Message.Length -gt 4096) { throw 'a pergunta do consultor excede 4096 caracteres.' }

    # Se AiEndpoint não foi passado, tenta advisor.json
    $config = $null
    try { $config = Get-WufwAdvisorConfig } catch { }
    if (-not $AiEndpoint -and $config) {
        $AiEndpoint = $config.endpoint
        try { $AiKey = Get-WufwAdvisorDecryptedKey } catch { $AiKey = $null }
    }
    # O modelo persistido vale mesmo quando o endpoint veio de --ai-endpoint.
    if (-not $AiModel -and $config -and $config.model) { $AiModel = "$($config.model)" }

    # Camada 2: LLM (se configurado)
    if ($AiEndpoint) {
        try {
            $result = Invoke-WufwAdvisorLlm -Message $Message -Endpoint $AiEndpoint -Key $AiKey -Model $AiModel
            if ($result) { return $result }
        } catch { }
        # Fallback para expert system
    }

    # Camada 1: Expert system (sempre disponível)
    return (Invoke-WufwAdvisorExpert -Message $Message)
}

function Invoke-WufwAdvisorExpert {
    <#
    .SYNOPSIS
        Expert system offline — analisa a intenção e responde com dados locais.
    #>
    param([string]$Message)
    $msg = $Message.ToLowerInvariant()

    # Classificação por regex (10 intenções, ordem importa).
    # suggest-rules vem ANTES de traffic-overview: o padrão amplo 'o que' de
    # traffic-overview capturava "o que abrir" e tornava a intenção inalcançável.
    $intent = if ($msg -match 'por\s+que.*bloquead|why.*block|motivo.*drop') { 'explain-block' }
        elseif ($msg -match 'segur|audit|vulnerab|risco|secure|safe') { 'security-audit' }
        elseif ($msg -match 'sugest|recomend|o que abrir|suggest|recommend') { 'suggest-rules' }
        elseif ($msg -match 'entrando|tráfego|traffic|drops|bloqueios|o que') { 'traffic-overview' }
        elseif ($msg -match 'qual regra|which rule|match') { 'find-rule' }
        elseif ($msg -match 'relat[óo]rio|report|exportar') { 'generate-report' }
        elseif ($msg -match 'como\s+fa[çc]o|comando\s+para|how\s+to|command|abro|abrir|libero|liberar') { 'how-to' }
        elseif ($msg -match 'status|estado|ativo|inativo') { 'status-report' }
        elseif ($msg -match 'tempor[áa]ria|expira|temporary|expire') { 'temporary-info' }
        else { 'generic-help' }

    # Coleta estado atual (pode falhar em testes sem store)
    $state = $null
    try { $state = Get-WufwState } catch { }

    switch ($intent) {
        'explain-block' {
            $ip = $null; $port = $null
            if ($Message -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') { $ip = $Matches[1] }
            if ($Message -match 'porta\s+(\d+)|port\s+(\d+)') { $port = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
            $lines = [System.Collections.ArrayList]::new()
            if ($ip -and $port) {
                [void]$lines.Add("**Análise do bloqueio: $ip porta $port**")
                [void]$lines.Add('')
                $wufwAction = 'desconhecido'
                if ($state) {
                    $defaultIn = $state.defaults.incoming
                    $wufwAction = if ($defaultIn -eq 'allow') { 'permitido' } else { 'bloqueado' }
                    $found = $false
                    foreach ($r in @($state.rules)) {
                        $rs = ConvertTo-WufwRuleString $r
                        if ($rs -match "port\s+$port\b") {
                            $wufwAction = if ($r.action -in @('deny','reject')) { 'bloqueado por regra' } else { 'permitido por regra' }
                            $found = $true; break
                        }
                    }
                    if (-not $found) {
                        [void]$lines.Add("Nenhuma regra WUFW específica casa com a porta $port.")
                        [void]$lines.Add("Ação padrão de entrada: $defaultIn → tráfego $wufwAction pelo padrão.")
                    }
                } else {
                    [void]$lines.Add('Estado do firewall não disponível; verifique com: wufw status')
                }
                [void]$lines.Add('')
                [void]$lines.Add("Para permitir esta conexão: wufw allow in from $ip to any port $port proto tcp")
                [void]$lines.Add('Sempre revise com --dry-run antes de aplicar.')
                $commands = @("wufw allow in from $ip to any port $port proto tcp")
                return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
            }
            [void]$lines.Add('Para analisar um bloqueio, informe o IP de origem e a porta.')
            return [ordered]@{ text = ($lines -join "`n"); commands = @(); tables = $null; severity = 'info'; source = 'expert' }
        }
        'security-audit' {
            $lines = [System.Collections.ArrayList]::new()
            $severity = 'info'
            $audit = $null
            try { if ($state) { $audit = Get-WufwDeepAudit $state } } catch { }
            if ($audit) {
                $issueCount = @($audit.issues).Count
                if ($issueCount -gt 0) {
                    $severity = 'warning'
                    [void]$lines.Add("**Auditoria: $issueCount problema(s)**")
                    [void]$lines.Add('')
                    foreach ($iss in @($audit.issues)) {
                        [void]$lines.Add("- $($iss.type) [$($iss.severity)]: $($iss.count)")
                    }
                } else {
                    [void]$lines.Add('**Auditoria: nenhum problema encontrado**')
                }
                [void]$lines.Add('')
                $tmpCount = $audit.temporary.count
                if ($tmpCount -gt 0) { [void]$lines.Add("Regras temporárias: $tmpCount") }
                [void]$lines.Add('Para diagnóstico completo: wufw doctor --deep')
            } else {
                [void]$lines.Add('Não foi possível executar a auditoria.')
                [void]$lines.Add('Verifique o estado com: wufw status')
            }
            return [ordered]@{ text = ($lines -join "`n"); commands = @('wufw doctor --deep'); tables = $null; severity = $severity; source = 'expert' }
        }
        'traffic-overview' {
            $lines = [System.Collections.ArrayList]::new()
            [void]$lines.Add('**Visão geral do tráfego**')
            [void]$lines.Add('')
            if ($state) {
                $enabled = if ($state.enabled) { 'ativo' } else { 'inativo' }
                [void]$lines.Add("WUFW: $enabled · padrão entrada: $($state.defaults.incoming) · saída: $($state.defaults.outgoing)")
                [void]$lines.Add("Regras: $(@($state.rules).Count) · logging: $($state.logging)")
                [void]$lines.Add('')
            }
            [void]$lines.Add('Para monitorar tráfego:')
            [void]$lines.Add('  wufw monitor          ← painel TUI')
            [void]$lines.Add('  wufw log summary      ← resumo do log')
            [void]$lines.Add('  wufw log summary --drops  ← só bloqueios')
            $commands = @('wufw log summary', 'wufw log summary --drops')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'suggest-rules' {
            $lines = [System.Collections.ArrayList]::new()
            [void]$lines.Add('**Sugestão de regras**')
            [void]$lines.Add('')
            [void]$lines.Add('Para analisar tráfego bloqueado e sugerir regras:')
            [void]$lines.Add('  wufw suggest --drops')
            [void]$lines.Add('')
            [void]$lines.Add('O comando analisa o log e sugere regras allow para tráfego legítimo bloqueado.')
            [void]$lines.Add('Use --dry-run para validar antes de aplicar.')
            $commands = @('wufw suggest --drops')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'find-rule' {
            $lines = [System.Collections.ArrayList]::new()
            if ($state) {
                [void]$lines.Add("**Regras declaradas ($(@($state.rules).Count)):**")
                [void]$lines.Add('')
                $i = 1
                foreach ($r in @($state.rules)) {
                    $rs = ConvertTo-WufwRuleString $r
                    $exp = if ($r.expiresAt) { " [expira: $($r.expiresAt)]" } else { '' }
                    [void]$lines.Add("  #$i  $rs$exp")
                    $i++
                }
            } else {
                [void]$lines.Add('Estado do firewall não disponível.')
            }
            [void]$lines.Add('')
            [void]$lines.Add('Para detalhes: wufw show')
            $commands = @('wufw show', 'wufw status verbose')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'generate-report' {
            $lines = [System.Collections.ArrayList]::new()
            [void]$lines.Add('**Relatório de auditoria WUFW**')
            [void]$lines.Add('')
            if ($state) {
                [void]$lines.Add("Gerado: $([DateTimeOffset]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC'))")
                [void]$lines.Add("Regras: $(@($state.rules).Count) · Status: $(if ($state.enabled) { 'ATIVO' } else { 'INATIVO' })")
                [void]$lines.Add("Padrão entrada: $($state.defaults.incoming) | saída: $($state.defaults.outgoing)")
                [void]$lines.Add("Logging: $($state.logging)")
                $audit = $null
                try { $audit = Get-WufwDeepAudit $state } catch { }
                if ($audit) {
                    [void]$lines.Add("Problemas: $(@($audit.issues).Count)")
                    foreach ($iss in @($audit.issues)) { [void]$lines.Add("  - $($iss.type) [$($iss.severity)]: $($iss.count)") }
                }
            } else { [void]$lines.Add('Estado não disponível.') }
            [void]$lines.Add('')
            [void]$lines.Add('Relatório completo: wufw doctor --deep')
            $commands = @('wufw doctor --deep', 'wufw export relatorio.json')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'how-to' {
            $lines = [System.Collections.ArrayList]::new()
            $port = $null; $proto = 'tcp'
            if ($msg -match 'porta\s+(\d+)|port\s+(\d+)') { $port = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
            if ($msg -match 'udp') { $proto = 'udp' }
            if ($port) {
                [void]$lines.Add("**Como abrir a porta $port ($proto)**")
                [void]$lines.Add('')
                [void]$lines.Add("Para permitir tráfego de entrada na porta ${port}:")
                [void]$lines.Add("  wufw allow in to any port $port/$proto")
                [void]$lines.Add('')
                [void]$lines.Add('Se precisar restringir a origem:')
                [void]$lines.Add("  wufw allow in from IP_ORIGEM to any port $port/$proto")
                [void]$lines.Add('')
                [void]$lines.Add('Sempre use --dry-run primeiro:')
                [void]$lines.Add("  wufw --dry-run allow in to any port $port/$proto")
                [void]$lines.Add('')
                [void]$lines.Add('No Windows, reject vira drop silencioso (sem RST).')
                $commands = @("wufw allow in to any port $port/$proto")
            } else {
                [void]$lines.Add('**Como usar o WUFW**')
                [void]$lines.Add('')
                [void]$lines.Add('Comandos úteis:')
                [void]$lines.Add('  wufw status')
                [void]$lines.Add('  wufw allow in to any port 80/tcp')
                [void]$lines.Add('  wufw deny in from IP to any')
                [void]$lines.Add('  wufw doctor --fix')
                [void]$lines.Add('  wufw help')
                $commands = @('wufw help')
            }
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'status-report' {
            $lines = [System.Collections.ArrayList]::new()
            if ($state) {
                $enabled = if ($state.enabled) { 'ATIVO' } else { 'INATIVO' }
                [void]$lines.Add("**WUFW: $enabled**")
                [void]$lines.Add('')
                [void]$lines.Add("Padrão entrada: $($state.defaults.incoming)")
                [void]$lines.Add("Padrão saída: $($state.defaults.outgoing)")
                [void]$lines.Add("Regras: $(@($state.rules).Count)")
                [void]$lines.Add("Logging: $($state.logging)")
                [void]$lines.Add("Geração: $($state.generation)")
                $drift = $null
                if (Test-WufwAdmin) {
                    try { $drift = [bool](Test-WufwDrift $state) } catch { $drift = $null }
                }
                if ($null -ne $drift) {
                    [void]$lines.Add("Drift: $(if ($drift) { 'SIM — execute wufw doctor --fix' } else { 'nenhum' })")
                } else {
                    [void]$lines.Add('Drift: não verificado (sem elevação)')
                }
                $temps = @(Get-WufwTemporaryRules $state)
                if ($temps.Count -gt 0) {
                    $nextExp = Get-WufwNextTemporaryExpiration $state
                    [void]$lines.Add("Temporárias: $($temps.Count)$(if ($nextExp) { ", próxima: $nextExp" })")
                }
            } else {
                [void]$lines.Add('WUFW: estado não disponível')
            }
            $commands = @('wufw status verbose')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        'temporary-info' {
            $lines = [System.Collections.ArrayList]::new()
            if ($state) {
                $temps = @(Get-WufwTemporaryRules $state)
                if ($temps.Count -gt 0) {
                    [void]$lines.Add("**Regras temporárias: $($temps.Count)**")
                    [void]$lines.Add('')
                    foreach ($t in $temps) {
                        $rs = ConvertTo-WufwRuleString $t
                        $exp = if ($t.expiresAt) { " (expira: $($t.expiresAt))" } else { '' }
                        [void]$lines.Add("  - $rs$exp")
                    }
                    $nextExp = Get-WufwNextTemporaryExpiration $state
                    if ($nextExp) { [void]$lines.Add(''); [void]$lines.Add("Próxima expiração: $nextExp") }
                } else {
                    [void]$lines.Add('Nenhuma regra temporária ativa.')
                }
            } else {
                [void]$lines.Add('Estado não disponível.')
            }
            [void]$lines.Add('')
            [void]$lines.Add('Para gerenciar: wufw temporary list | extend | revoke')
            $commands = @('wufw temporary list')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
        default {
            # generic-help
            $lines = [System.Collections.ArrayList]::new()
            [void]$lines.Add('**Consultor WUFW — como posso ajudar?**')
            [void]$lines.Add('')
            [void]$lines.Add('Pergunte sobre:')
            [void]$lines.Add('  - "por que X está bloqueado na porta Y?"')
            [void]$lines.Add('  - "minha configuração está segura?"')
            [void]$lines.Add('  - "o que está entrando?"')
            [void]$lines.Add('  - "como abro a porta X?"')
            [void]$lines.Add('  - "qual o status do firewall?"')
            [void]$lines.Add('')
            if ($state) {
                $enabled = if ($state.enabled) { 'ATIVO' } else { 'INATIVO' }
                [void]$lines.Add("WUFW $enabled · $(@($state.rules).Count) regras · logging $($state.logging)")
            }
            [void]$lines.Add('Comandos úteis: wufw help | wufw status | wufw doctor')
            $commands = @('wufw help', 'wufw status', 'wufw doctor')
            return [ordered]@{ text = ($lines -join "`n"); commands = $commands; tables = $null; severity = 'info'; source = 'expert' }
        }
    }
}

$script:WufwLlmCallTimestamps = [System.Collections.ArrayList]::new()

function Invoke-WufwAdvisorLlm {
    <#
    .SYNOPSIS
        Adapter para LLM OpenAI-compatible (Ollama, OpenAI, Azure, LM Studio).
    .DESCRIPTION
        Envia a mensagem com system prompt contextualizado e valida a resposta.
        Rate-limited a 10 chamadas/minuto. Fallback retorna $null.
    #>
    param([string]$Message, [string]$Endpoint, [string]$Key = $null, [string]$Model = $null)

    # Rate limiting: max 10 chamadas/minuto
    $now = [DateTimeOffset]::UtcNow
    $cutoff = $now.AddSeconds(-60)
    $script:WufwLlmCallTimestamps = [System.Collections.ArrayList]@(
        @($script:WufwLlmCallTimestamps) | Where-Object { $_ -gt $cutoff }
    )
    if ($script:WufwLlmCallTimestamps.Count -ge 10) {
        return [ordered]@{
            text     = 'Limite de consultas IA atingido (10/min). Usando análise offline.'
            commands = @()
            tables   = $null
            severity = 'info'
            source   = 'expert'
        }
    }
    [void]$script:WufwLlmCallTimestamps.Add($now)

    # Coleta contexto para system prompt
    $state = $null
    try { $state = Get-WufwState } catch { }
    $stateLines = @()
    if ($state) {
        $stateLines += "enabled: $(if ($state.enabled) { 'true' } else { 'false' })"
        $stateLines += "defaults: incoming=$($state.defaults.incoming), outgoing=$($state.defaults.outgoing)"
        $stateLines += "logging: $($state.logging)"
        $stateLines += "regras: $(@($state.rules).Count) declaradas"
        $contextRules = @($state.rules | Select-Object -First 100)
        foreach ($r in $contextRules) { $stateLines += "  - $(ConvertTo-WufwRuleString $r)" }
        if (@($state.rules).Count -gt $contextRules.Count) {
            $stateLines += "  - ... $(@($state.rules).Count - $contextRules.Count) regra(s) adicionais omitidas do contexto"
        }
    }
    $systemPrompt = @"
Voce e o Consultor WUFW, assistente especialista em firewall Windows.
Responda em portugues brasileiro. Seja conciso e pratico.

COMANDOS DISPONIVEIS:
wufw allow|deny|reject|limit ...     gerenciar regras
wufw status [verbose|numbered]       ver estado
wufw show [filtros]                  ver regras
wufw doctor [--fix] [--deep]         diagnostico
wufw explain in|out ...              explicar fluxo
wufw suggest [filtros]               sugerir regras
wufw temporary list|extend|revoke    regras temporarias
wufw logging off|low|medium|high     configurar log
wufw harden incoming|outgoing|all    fortalecer
wufw monitor                         painel em tempo real
wufw --dashboard                     painel web

ESTADO ATUAL:
$($stateLines -join "`n")

REGRAS DE SEGURANCA:
- NUNCA sugira comandos que nao existam na referencia acima.
- NUNCA execute mutacoes. Apenas sugira comandos.
- Sempre avise sobre --dry-run antes de mutacoes.
- reject vira drop silencioso no Windows; avise.
"@
    $body = @{
        messages    = @(@{ role = 'system'; content = $systemPrompt }, @{ role = 'user'; content = $Message })
        temperature = 0.3
        max_tokens  = 1024
    }
    # 'model' é obrigatório na API OpenAI-compatible: sem ele o servidor responde
    # 400 e o consultor caía silenciosamente para o modo offline.
    if ($Model) { $body['model'] = $Model }
    $headers = @{ 'Content-Type' = 'application/json' }
    if ($Key) { $headers['Authorization'] = "Bearer $Key" }
    $uri = "$("$Endpoint".TrimEnd('/'))/chat/completions"
    try {
        $response = Invoke-RestMethod -Uri $uri -Method Post -Headers $headers `
            -Body ($body | ConvertTo-Json -Depth 6) -TimeoutSec 15 -ErrorAction Stop
        $responseText = "$($response.choices[0].message.content)"
        if ([string]::IsNullOrWhiteSpace($responseText)) { return $null }
        $commands = @()
        $knownVerbs = @(
            'allow','deny','reject','limit','insert','prepend','delete','default','logging',
            'enable','disable','reload','harden','unharden','doctor','explain','temporary',
            'learn','cleanup','snapshot','init','suggest','app','etw','log','monitor','status',
            'show','reset','validate','diff','export','apply','import','recovery','confirm','rollback'
        )
        foreach ($m in [regex]::Matches($responseText, 'wufw\s+(' + ($knownVerbs -join '|') + ')\b[^\n]*')) {
            $cmd = $m.Value.Trim()
            $tokens = @($cmd -replace '^wufw\s+', '' -split '\s+' | Where-Object { $_ })
            if ($tokens.Count -eq 0) { continue }
            $verb = "$($tokens[0])".ToLowerInvariant()
            if ($verb -notin $knownVerbs) { continue }
            if ($verb -in @('allow','deny','reject','limit','insert','prepend')) {
                try { [void](ConvertFrom-WufwRuleTokens $tokens); $commands += $cmd } catch { }
            }
            else {
                $commands += $cmd
            }
        }
        return [ordered]@{ text = $responseText; commands = $commands; tables = $null; severity = 'info'; source = 'llm' }
    } catch {
        return $null
    }
}

