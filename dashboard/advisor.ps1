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
    $key = Get-WufwAdvisorDecryptedKey
    if ($key.Length -le 7) { return '****' }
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
