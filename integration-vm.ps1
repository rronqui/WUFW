#requires -Version 7.2
[CmdletBinding()]
param(
    [switch]$IUnderstandThisChangesFirewall
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSCommandPath
$pwsh = (Get-Command pwsh.exe -ErrorAction Stop).Source
$installDir = Join-Path $env:ProgramFiles 'wufw'
$installedScript = Join-Path $installDir 'wufw.ps1'
$resultPath = Join-Path $root 'integration-result.json'
$logPath = Join-Path $root 'integration-transcript.txt'
$steps = [Collections.Generic.List[string]]::new()
$success = $false
$failure = $null
$suiteProfileBefore = $null
$sentinelName = 'wufw-integration-sentinel'

function Write-Step {
    param([string]$Name)
    $steps.Add($Name)
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
}

function Assert-Integration {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Get-IntegrationProfileSnapshot {
    return @(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop |
        Sort-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name = "$($_.Name)"; Enabled = "$($_.Enabled)"
                DefaultInboundAction = "$($_.DefaultInboundAction)"; DefaultOutboundAction = "$($_.DefaultOutboundAction)"
                LogBlocked = "$($_.LogBlocked)"; LogAllowed = "$($_.LogAllowed)"; LogIgnored = "$($_.LogIgnored)"
                LogMaxSizeKilobytes = [int]$_.LogMaxSizeKilobytes
            }
        })
}

function Test-IntegrationProfileSnapshotEqual {
    param($A, $B)
    return ((@($A | Sort-Object Name) | ConvertTo-Json -Depth 4 -Compress) -ceq
        (@($B | Sort-Object Name) | ConvertTo-Json -Depth 4 -Compress))
}

function Restore-IntegrationProfileSnapshot {
    param($Snapshot)
    foreach ($p in @($Snapshot)) {
        Set-NetFirewallProfile -Name $p.Name -PolicyStore PersistentStore -Enabled $p.Enabled `
            -DefaultInboundAction $p.DefaultInboundAction -DefaultOutboundAction $p.DefaultOutboundAction `
            -LogBlocked $p.LogBlocked -LogAllowed $p.LogAllowed -LogIgnored $p.LogIgnored `
            -LogMaxSizeKilobytes $p.LogMaxSizeKilobytes -ErrorAction Stop
    }
}

function Invoke-InstalledWufw {
    param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "wufw falhou ($LASTEXITCODE): $($Arguments -join ' ')"
    }
}

if (-not $IUnderstandThisChangesFirewall) {
    throw 'Teste recusado. Execute novamente com -IUnderstandThisChangesFirewall dentro da VM isolada.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Execute este teste em um PowerShell 7 elevado dentro da VM.'
}

$computer = Get-CimInstance Win32_ComputerSystem
if ("$($computer.Manufacturer) $($computer.Model)" -notmatch 'VirtualBox|innotek|Oracle') {
    throw "Teste recusado fora do VirtualBox: $($computer.Manufacturer) $($computer.Model)"
}

$externalRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Where-Object State -eq 'Alive')
if ($externalRoutes.Count -ne 0) {
    throw 'Teste recusado: existe uma rota IPv4 padrão ativa. Desconecte a NAT antes de continuar.'
}

Start-Transcript -LiteralPath $logPath -Force | Out-Null
try {
    $suiteProfileBefore = Get-IntegrationProfileSnapshot
    Write-Step 'Guardas de segurança da VM'
    Write-Host "Virtualização: $($computer.Manufacturer) $($computer.Model)"
    Write-Host 'Rede: nenhuma rota IPv4 padrão ativa.'
    Write-Host "Token: elevado ($($identity.Name))."

    Write-Step 'Instalação e atualização idempotente'
    $installer = Join-Path $root 'install.ps1'
    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installer -Force
    if ($LASTEXITCODE -ne 0) { throw "instalação falhou: $LASTEXITCODE" }
    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installer -Force
    if ($LASTEXITCODE -ne 0) { throw "atualização falhou: $LASTEXITCODE" }
    foreach ($name in @('wufw.ps1', 'wufw.cmd', 'uninstall.ps1', 'uninstall.cmd', 'install-manifest.json')) {
        Assert-Integration (Test-Path -LiteralPath (Join-Path $installDir $name)) "arquivo instalado ausente: $name"
    }
    $installedVersion = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --version | Out-String).Trim()
    Assert-Integration ($LASTEXITCODE -eq 0 -and $installedVersion -eq 'wufw 1.3.1') "versão instalada inesperada: $installedVersion" # x-release-please-version

    Write-Step 'Autoteste instalado'
    Invoke-InstalledWufw 'self-test'

    Write-Step 'Baseline distinto e regra externa sentinela'
    Set-NetFirewallProfile -Name Domain -PolicyStore PersistentStore -LogBlocked False -LogAllowed True `
        -LogIgnored True -LogMaxSizeKilobytes 6144 -ErrorAction Stop
    $expectedBaseline = Get-IntegrationProfileSnapshot
    Remove-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $sentinelName -DisplayName 'Sentinela externa do teste WUFW' `
        -Group 'wufw-integration' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 65001 `
        -Profile Any -Enabled True -PolicyStore PersistentStore -ErrorAction Stop | Out-Null

    Write-Step 'Auditoria ETW/WFP reversível'
    Invoke-InstalledWufw 'etw' 'status'
    Invoke-InstalledWufw 'etw' 'enable' 'all'
    $auditManifestPath = Join-Path $env:ProgramData 'wufw\etw-audit.json'
    Assert-Integration (Test-Path -LiteralPath $auditManifestPath) 'manifesto ETW não foi criado.'
    $auditManifest = Get-Content -LiteralPath $auditManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Integration ([int]$auditManifest.requestedFlags -eq 3) 'flags ETW solicitadas não são all=3.'
    Invoke-InstalledWufw 'etw' 'status'
    Invoke-InstalledWufw 'etw' 'disable'
    Assert-Integration (-not (Test-Path -LiteralPath $auditManifestPath)) 'manifesto ETW permaneceu após restauração.'

    Write-Step 'Edição inativa não altera perfis globais'
    Invoke-InstalledWufw '--force' 'allow' 'from' '10.77.0.20' 'to' 'any' 'port' '8080' 'proto' 'tcp' 'comment' 'cliente ubuntu do laboratorio'
    Invoke-InstalledWufw '--force' 'allow' '5353/udp' 'profile' 'private,domain' 'interface-type' 'wired' `
        'program' 'C:\Windows\System32\svchost.exe' 'service' 'Dnscache' 'comment' 'escopos nativos da integracao'
    Invoke-InstalledWufw '--accept-lockout-risk' '--force' 'default' 'deny' 'incoming'
    Invoke-InstalledWufw '--force' 'default' 'allow' 'outgoing'
    Invoke-InstalledWufw 'logging' 'medium'
    Assert-Integration (Test-IntegrationProfileSnapshotEqual $expectedBaseline (Get-IntegrationProfileSnapshot)) 'editar regras/defaults/logging enquanto inativo alterou perfis globais.'
    $inactiveRules = @(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction Stop)
    Assert-Integration ($inactiveRules.Count -gt 0) 'nenhuma regra WUFW foi compilada enquanto inativo.'
    Assert-Integration (@($inactiveRules | Where-Object Enabled -ne 'False').Count -eq 0) 'regra WUFW ficou ativa antes de enable.'
    $native = $inactiveRules | Where-Object DisplayName -like '*escopos nativos da integracao*' | Select-Object -First 1
    Assert-Integration ($null -ne $native) 'regra com escopos nativos não foi materializada.'
    $nativeApp = $native | Get-NetFirewallApplicationFilter
    $nativeSvc = $native | Get-NetFirewallServiceFilter
    $nativeIf = $native | Get-NetFirewallInterfaceTypeFilter
    Assert-Integration ("$($native.Profile)" -match 'Domain' -and "$($native.Profile)" -match 'Private') 'perfil nativo não foi preservado.'
    Assert-Integration ("$($nativeApp.Program)" -like '*svchost.exe') 'filtro Program não foi preservado.'
    Assert-Integration ("$($nativeSvc.Service)" -eq 'Dnscache') 'filtro Service não foi preservado.'
    Assert-Integration ("$($nativeIf.InterfaceType)" -eq 'Wired') 'filtro InterfaceType não foi preservado.'

    Write-Step 'IDs, JSON, configuração declarativa e snapshots'
    $statusJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status numbered | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $statusJson.schemaVersion -eq 1) 'status JSON inválido.'
    Assert-Integration (@($statusJson.data.rules | Where-Object id -NotMatch '^r-[a-z0-9-]{16,64}$').Count -eq 0) 'ID estável ausente ou inválido.'
    Assert-Integration (-not [bool]$statusJson.data.drift) 'estado recém-compilado foi reportado incorretamente como drift.'
    $exportPath = Join-Path $root 'integration-state-export.json'
    Invoke-InstalledWufw '--force' 'export' $exportPath
    Invoke-InstalledWufw 'validate' $exportPath
    Invoke-InstalledWufw '--force' 'snapshot' 'create' 'integration-before'
    Invoke-InstalledWufw 'logging' 'high'
    $snapshotDiff = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json snapshot diff integration-before | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $snapshotDiff.data.changed) 'snapshot diff não detectou a mudança.'
    Invoke-InstalledWufw '--force' 'snapshot' 'restore' 'integration-before'
    $afterRestore = Get-Content -LiteralPath (Join-Path $env:ProgramData 'wufw\state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Integration ($afterRestore.logging -eq 'medium') 'snapshot restore não recuperou logging medium.'
    Invoke-InstalledWufw '--force' 'snapshot' 'delete' 'integration-before'
    Remove-Item -LiteralPath $exportPath -Force -ErrorAction SilentlyContinue

    $doctorJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json doctor | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $doctorJson.data.healthy) 'doctor elevado reportou erro de integridade.'

    Write-Step 'Ativação, disable seguro e reativação'
    Invoke-InstalledWufw '--accept-lockout-risk' '--force' 'enable'

    Write-Step 'Regra temporária, tarefa SYSTEM e expiração real'
    $temporaryJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --force allow 65005/tcp --expires-in 30s comment 'expiracao real da integracao' | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $temporaryJson.data.temporary -and $temporaryJson.data.id -match '^r-') 'regra temporária não foi criada.'
    $temporaryId = "$($temporaryJson.data.id)"
    $temporaryTask = Get-ScheduledTask -TaskName 'wufw-temporary-rules' -ErrorAction SilentlyContinue
    Assert-Integration ($null -ne $temporaryTask) 'tarefa de expiração não foi criada.'
    $temporaryPrincipal = "$($temporaryTask.Principal.UserId)"
    $temporaryPrincipalSid = try {
        ([Security.Principal.NTAccount]$temporaryPrincipal).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch { $temporaryPrincipal }
    Assert-Integration ($temporaryPrincipalSid -eq 'S-1-5-18') "tarefa de expiração não executa como SYSTEM: '$temporaryPrincipal' ($temporaryPrincipalSid)."
    Assert-Integration ("$($temporaryTask.Principal.LogonType)" -eq 'ServiceAccount') 'tarefa de expiração não usa logon ServiceAccount.'
    Assert-Integration (@($temporaryTask.Triggers).Count -ge 2) 'tarefa de expiração não possui boot e próxima expiração.'
    Assert-Integration ("$($temporaryTask.Actions.Arguments)" -like "*$installedScript*internal expire-temporary*") 'ação da tarefa não referencia o script instalado/worker esperado.'
    Assert-Integration (@(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction Stop |
        Where-Object DisplayName -like '*65005*').Count -gt 0) 'regra temporária não chegou ao PersistentStore.'

    $expirationDeadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 2
        $temporaryStatus = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json temporary list | Out-String) | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) { throw 'temporary list falhou durante espera de expiração.' }
        $temporaryStillPresent = @($temporaryStatus.data.rules | Where-Object id -eq $temporaryId).Count -gt 0
        $temporaryFilterStillPresent = @(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
            Where-Object DisplayName -like '*65005*').Count -gt 0
        $temporaryTaskStillPresent = $null -ne (Get-ScheduledTask -TaskName 'wufw-temporary-rules' -ErrorAction SilentlyContinue)
    } while (($temporaryStillPresent -or $temporaryFilterStillPresent -or $temporaryTaskStillPresent) -and (Get-Date) -lt $expirationDeadline)

    Assert-Integration (-not $temporaryStillPresent) 'regra temporária não expirou dentro de 90 segundos.'
    Assert-Integration (-not $temporaryFilterStillPresent) 'filtro da regra temporária permaneceu após expiração.'
    Assert-Integration (-not $temporaryTaskStillPresent) 'tarefa temporária permaneceu sem próxima expiração.'
    $stateAfterExpiration = Get-Content -LiteralPath (Join-Path $env:ProgramData 'wufw\state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Integration ([int]$stateAfterExpiration.version -eq 4) 'estado não foi persistido como schema v4.'

    Write-Step 'Aprendizagem supervisionada com log sintético'
    $learningLog = Join-Path $root 'integration-learning-firewall.log'
    $oldWufwLog = $env:WUFW_LOG
    $env:WUFW_LOG = $learningLog
    try {
        Invoke-InstalledWufw 'learn' 'start' '--duration' '1m' '--source' 'file'
        # O formato pfirewall.log tem precisão de segundos. Aguarda atravessar o
        # segundo de início para que o arredondamento nunca coloque o evento
        # alguns milissegundos antes da janela persistida.
        Start-Sleep -Seconds 2
        $learningStamp = Get-Date
        [IO.File]::WriteAllText(
            $learningLog,
            "$($learningStamp.ToString('yyyy-MM-dd HH:mm:ss')) DROP TCP 203.0.113.25 10.77.0.10 53000 65006 60 S 1 0 64240 - - - RECEIVE`n",
            [Text.UTF8Encoding]::new($false)
        )
        Start-Sleep -Seconds 2
        Invoke-InstalledWufw 'learn' 'stop'
        $reviewJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json learn review | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and $reviewJson.data.examined -eq 1) 'review não leu exatamente o evento da janela.'
        Assert-Integration (@($reviewJson.data.suggestions).Count -eq 1) 'review não produziu exatamente uma sugestão.'
        Assert-Integration ($reviewJson.data.suggestions[0].risk -eq 'high' -and $reviewJson.data.suggestions[0].rule -match '65006') 'risco/regra da sugestão não corresponde ao bloqueio de entrada.'

        $beforeLearningApply = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
        $previewJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --dry-run learn apply 1 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and $previewJson.data.changed -and $previewJson.data.dryRun) 'preview da seleção supervisionada falhou.'
        $afterLearningPreview = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
        Assert-Integration (@($beforeLearningApply.data.rules).Count -eq @($afterLearningPreview.data.rules).Count) 'learn apply --dry-run alterou o estado.'

        $applyJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --force learn apply 1 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and $applyJson.data.changed -and @($applyJson.data.applied).Count -eq 1) 'seleção supervisionada não foi aplicada atomicamente.'
        $learnedStatus = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
        $learnedRule = @($learnedStatus.data.rules | Where-Object text -like '*65006*')[0]
        Assert-Integration ($learnedRule.id -match '^r-') 'regra aprendida não apareceu no estado.'
        Assert-Integration (@(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction Stop |
            Where-Object DisplayName -like '*65006*').Count -gt 0) 'regra aprendida não chegou ao PersistentStore.'
        Invoke-InstalledWufw '--force' 'delete' $learnedRule.id
        Invoke-InstalledWufw '--force' 'learn' 'discard'
    }
    finally {
        $env:WUFW_LOG = $oldWufwLog
        Remove-Item -LiteralPath $learningLog -Force -ErrorAction SilentlyContinue
    }

    Write-Step 'Observabilidade: log summary, filtros ricos, suggest e ETW'
    # Parte determinística: log sintético com varredura (16 portas), saída
    # permitida, saída bloqueada e ruído SSDP.
    $observabilityLog = Join-Path $root 'integration-observability-firewall.log'
    $oldObservabilityWufwLog = $env:WUFW_LOG
    $env:WUFW_LOG = $observabilityLog
    try {
        $obsStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        $obsLines = [Collections.Generic.List[string]]::new()
        for ($p = 1; $p -le 16; $p++) {
            $obsLines.Add("$obsStamp DROP TCP 203.0.113.77 10.77.0.10 50000 $p 60 S 1 0 64240 - - - RECEIVE")
        }
        $obsLines.Add("$obsStamp ALLOW TCP 10.77.0.10 10.77.0.20 50001 443 60 - 0 0 0 - - - SEND")
        $obsLines.Add("$obsStamp DROP UDP 10.77.0.10 203.0.113.99 50002 53 60 - 0 0 0 - - - SEND")
        $obsLines.Add("$obsStamp ALLOW UDP 10.77.0.10 239.255.255.250 50003 1900 60 - 0 0 0 - - - SEND")
        [IO.File]::WriteAllLines($observabilityLog, [string[]]$obsLines.ToArray(), [Text.UTF8Encoding]::new($false))

        $summaryJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log summary --window 3600 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and [bool]$summaryJson.ok) 'log summary falhou sobre o log sintético.'
        Assert-Integration ([int]$summaryJson.data.totals.total -eq 19) "summary não contou 19 eventos: $($summaryJson.data.totals.total)."
        Assert-Integration ([int]$summaryJson.data.totals.inbound.dropped -eq 16) 'summary não contou 16 drops de entrada.'
        Assert-Integration ([int]$summaryJson.data.totals.outbound.allowed -eq 2 -and [int]$summaryJson.data.totals.outbound.dropped -eq 1) 'split por direção incorreto no summary.'
        Assert-Integration ([int]$summaryJson.data.totals.noise -eq 1) 'ruído SSDP não foi classificado como ruído local.'
        Assert-Integration (@($summaryJson.data.alerts | Where-Object type -eq 'portscan').Count -eq 1) 'alerta de varredura não foi emitido.'
        Assert-Integration ("$(@($summaryJson.data.alerts)[0].text)" -match '16 portas') 'evidência do alerta de varredura ausente.'

        $tailRangeJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log tail --port 1:8 --proto tcp --lines 100 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and [int]$tailRangeJson.data.returned -eq 8) 'filtro por faixa de portas não devolveu exatamente 8 eventos.'
        $tailNotPortJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log tail --drops --not-port 1:16 --lines 100 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0 -and [int]$tailNotPortJson.data.returned -eq 1) '--not-port não excluiu a varredura dos drops.'

        $suggestJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json suggest --source file --lines 100 | Out-String) | ConvertFrom-Json
        Assert-Integration ($LASTEXITCODE -eq 0) 'suggest falhou sobre o log sintético.'
        Assert-Integration (@($suggestJson.data.suggestions | Where-Object rule -match '^allow in to 10\.77\.0\.10 ').Count -ge 1) 'suggest não produziu regra de entrada para drops RECEIVE.'
        Assert-Integration (@($suggestJson.data.suggestions | Where-Object rule -eq 'allow out to 203.0.113.99 port 53 proto udp').Count -eq 1) 'suggest não produziu a regra de saída com direção correta.'
    }
    finally {
        $env:WUFW_LOG = $oldObservabilityWufwLog
        Remove-Item -LiteralPath $observabilityLog -Force -ErrorAction SilentlyContinue
    }

    # Parte real: auditoria WFP habilitada, tráfego loopback gerado e a mesma
    # agregação lida da fonte ETW. Contagens exatas variam; a asserção exige
    # apenas que eventos reais apareçam e que a restauração seja completa.
    Invoke-InstalledWufw 'etw' 'enable' 'all'
    try {
        $etwSummaryJson = $null
        $etwDeadline = (Get-Date).AddSeconds(30)
        do {
            for ($i = 0; $i -lt 3; $i++) {
                try {
                    $probe = [Net.Sockets.TcpClient]::new()
                    $probe.Connect('127.0.0.1', 135)
                    $probe.Dispose()
                }
                catch { }
            }
            Start-Sleep -Seconds 2
            $etwSummaryJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log summary --source etw --window 300 | Out-String) | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0) { throw 'log summary --source etw falhou.' }
        } while ([int]$etwSummaryJson.data.totals.total -lt 1 -and (Get-Date) -lt $etwDeadline)
        Assert-Integration ("$($etwSummaryJson.data.source)" -eq 'etw') 'summary não reportou a fonte etw.'
        Assert-Integration ([int]$etwSummaryJson.data.totals.total -ge 1) 'nenhum evento WFP 5156/5157 apareceu no summary com auditoria habilitada.'

        & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log tail --source etw --app 'pwsh' --lines 10 | Out-Null
        Assert-Integration ($LASTEXITCODE -eq 0) '--app com fonte etw não foi aceito.'
        & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json log tail --app 'pwsh' --lines 10 | Out-Null
        Assert-Integration ($LASTEXITCODE -eq 1) '--app sem fonte etw deveria ser recusado com código 1.'
    }
    finally {
        & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript etw disable
    }
    Assert-Integration ($LASTEXITCODE -eq 0) 'etw disable falhou após o teste de observabilidade.'
    Assert-Integration (-not (Test-Path -LiteralPath (Join-Path $env:ProgramData 'wufw\etw-audit.json'))) 'manifesto ETW permaneceu após o teste de observabilidade.'

    Write-Step 'Auditoria profunda e limpeza conservadora'
    Invoke-InstalledWufw '--force' 'allow' '65007/tcp' 'comment' 'base da auditoria profunda'
    Invoke-InstalledWufw '--force' 'deny' '65007/tcp' 'comment' 'sombra comprovada da auditoria'
    Invoke-InstalledWufw '--force' 'allow' '65008/tcp' 'program' 'C:\wufw-integration\definitely-missing.exe' 'comment' 'orfao da auditoria'
    $deepJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json doctor --deep | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $deepJson.data.deep) 'doctor --deep falhou ou não marcou modo profundo.'
    Assert-Integration (@($deepJson.data.deepAudit.declared.shadowed | Where-Object rule -like '*65007*').Count -ge 1) 'sombra integral não foi detectada.'
    Assert-Integration (@($deepJson.data.deepAudit.declared.orphanedPrograms | Where-Object program -like '*definitely-missing.exe').Count -eq 1) 'programa órfão não foi detectado.'

    $cleanupPreview = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --dry-run cleanup safe | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and @($cleanupPreview.data.removedIds).Count -eq 1) 'cleanup safe não selecionou somente o órfão.'
    $orphanId = "$(@($cleanupPreview.data.removedIds)[0])"
    Invoke-InstalledWufw '--force' 'cleanup' 'safe'
    $afterSafeCleanup = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
    Assert-Integration (@($afterSafeCleanup.data.rules | Where-Object id -eq $orphanId).Count -eq 0) 'cleanup safe não removeu o órfão.'
    Assert-Integration ($null -ne (Get-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) 'cleanup alterou a regra externa sentinela.'

    $shadowPreview = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --dry-run cleanup shadowed | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and @($shadowPreview.data.removedIds).Count -ge 1) 'cleanup shadowed explícito não encontrou a sombra.'
    Invoke-InstalledWufw '--force' 'cleanup' 'shadowed'
    $auditStatus = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
    $auditBase = @($auditStatus.data.rules | Where-Object text -like '*65007*')[0]
    Assert-Integration ($auditBase.id -match '^r-') 'cleanup shadowed removeu também a regra base.'
    Invoke-InstalledWufw '--force' 'delete' $auditBase.id

    Write-Step 'Explain efetivo e rollback temporizado'
    $explainJson = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json explain in proto tcp from 10.77.0.20 port 50000 to 10.77.0.10 port 8080 profile private | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and $explainJson.data.wufw.action -eq 'allow' -and $explainJson.data.wufw.ruleId -match '^r-') 'explain não encontrou a regra declarada esperada.'

    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --force --confirm-within 180 allow 65003/tcp comment 'rollback automatico da integracao' | Out-Null
    Assert-Integration ($LASTEXITCODE -eq 0) 'não foi possível armar alteração temporizada.'
    $pending = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json recovery list | Out-String) | ConvertFrom-Json
    $token = @($pending.data)[0].token
    Assert-Integration ($token -match '^[a-f0-9]{16}$') 'token de rollback não foi criado.'
    Invoke-InstalledWufw 'rollback' $token
    $rolled = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
    Assert-Integration (@($rolled.data.rules | Where-Object text -like '*65003*').Count -eq 0) 'rollback não removeu a alteração temporária.'
    Assert-Integration ($null -eq (Get-ScheduledTask -TaskName "wufw-rollback-$token" -ErrorAction SilentlyContinue)) 'tarefa permaneceu após rollback manual.'

    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json --force --confirm-within 180 allow 65004/tcp comment 'confirmacao da integracao' | Out-Null
    Assert-Integration ($LASTEXITCODE -eq 0) 'não foi possível armar alteração para confirmação.'
    $pending = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json recovery list | Out-String) | ConvertFrom-Json
    $token = @($pending.data)[0].token
    Invoke-InstalledWufw 'confirm' $token
    $confirmed = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
    $confirmedRule = @($confirmed.data.rules | Where-Object text -like '*65004*')[0]
    Assert-Integration ($confirmedRule.id -match '^r-') 'regra confirmada não permaneceu.'
    Invoke-InstalledWufw '--force' 'delete' $confirmedRule.id
    Invoke-InstalledWufw 'status' 'verbose'
    $postRecoveryStatus = (& $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --json status | Out-String) | ConvertFrom-Json
    Assert-Integration ($LASTEXITCODE -eq 0 -and -not [bool]$postRecoveryStatus.data.drift) 'rollback/confirm deixou drift entre estado e firewall.'
    $managed = @(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction Stop)
    Assert-Integration ($managed.Count -gt 0) 'nenhuma regra wufw apareceu no PersistentStore.'
    Assert-Integration (@($managed | Where-Object Enabled -ne 'True').Count -eq 0) 'há regra WUFW desabilitada após enable.'
    Assert-Integration (@(Get-NetFirewallProfile -PolicyStore PersistentStore |
        Where-Object Enabled -ne $true).Count -eq 0) 'nem todos os perfis foram habilitados.'
    $profileBaselinePath = Join-Path $env:ProgramData 'wufw\profile-baseline.json'
    $profileManifest = Get-Content -LiteralPath $profileBaselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Integration ([bool]$profileManifest.active) 'manifesto de baseline não está ativo após enable.'
    Invoke-InstalledWufw '--force' 'disable'
    Assert-Integration (Test-IntegrationProfileSnapshotEqual $expectedBaseline (Get-IntegrationProfileSnapshot)) 'disable não restaurou exatamente o baseline.'
    Assert-Integration (@(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore | Where-Object Enabled -ne 'False').Count -eq 0) 'disable não desabilitou todas as regras WUFW.'
    Assert-Integration ($null -ne (Get-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) 'disable removeu a regra externa sentinela.'
    $profileManifest = Get-Content -LiteralPath $profileBaselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Integration (-not [bool]$profileManifest.active) 'baseline permaneceu ativo após restauração confirmada.'
    Invoke-InstalledWufw '--accept-lockout-risk' '--force' 'enable'

    Write-Step 'Hardening real e restauração'
    Invoke-InstalledWufw '--dry-run' 'harden' 'incoming'
    Invoke-InstalledWufw '--accept-lockout-risk' '--force' 'harden' 'incoming'
    Invoke-InstalledWufw 'harden' 'status'
    Invoke-InstalledWufw '--force' 'unharden' 'all'

    Write-Step 'Limit e tarefa agendada'
    Invoke-InstalledWufw '--force' 'limit' '2222/tcp' 'comment' 'teste limit da vm'
    Assert-Integration ($null -ne (Get-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue)) 'tarefa limit não foi criada.'
    # Simula o resíduo que versões antigas podiam deixar: tarefa apagada sem
    # encerrar o pwsh.exe já iniciado. O comando remove precisa achar e matar
    # somente esse processo órfão pela linha de comando exata.
    Unregister-ScheduledTask -TaskName 'wufw-limit-watcher' -Confirm:$false -ErrorAction Stop
    Start-Sleep -Milliseconds 500
    Invoke-InstalledWufw 'limit-watcher' 'remove'
    Start-Sleep -Seconds 3
    $orphanWatchers = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { "$($_.CommandLine)" -match 'internal\s+watch-limits' })
    Assert-Integration ($orphanWatchers.Count -eq 0) 'limit-watcher remove não encerrou o processo órfão.'
    Invoke-InstalledWufw '--force' 'delete' 'limit' '2222/tcp' 'comment' 'teste limit da vm'
    Assert-Integration ($null -eq (Get-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue)) 'tarefa limit permaneceu após remover a última regra.'
    Start-Sleep -Seconds 3
    $watchers = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { "$($_.CommandLine)" -match 'internal\s+watch-limits' })
    Assert-Integration ($watchers.Count -eq 0) 'processo do observador limit permaneceu após a tarefa ser removida.'

    Write-Step 'Reset limitado aos artefatos WUFW'
    Invoke-InstalledWufw '--force' 'reset'
    Assert-Integration (@(Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction SilentlyContinue).Count -eq 0) 'regras wufw permaneceram após reset.'
    Assert-Integration (@(Get-NetFirewallRule -Group 'wufw-limit' -PolicyStore PersistentStore -ErrorAction SilentlyContinue).Count -eq 0) 'regras limit permaneceram após reset.'
    Assert-Integration (Test-IntegrationProfileSnapshotEqual $expectedBaseline (Get-IntegrationProfileSnapshot)) 'reset não restaurou exatamente o baseline.'
    Assert-Integration ($null -ne (Get-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) 'reset removeu a regra externa sentinela.'

    Write-Step 'Desinstalação completa a partir de estado ativo'
    Invoke-InstalledWufw '--force' 'allow' '65002/tcp' 'comment' 'regra temporaria para uninstall'
    Assert-Integration (Test-IntegrationProfileSnapshotEqual $expectedBaseline (Get-IntegrationProfileSnapshot)) 'regra adicionada inativa alterou perfis antes da desinstalação.'
    Invoke-InstalledWufw '--accept-lockout-risk' '--force' 'enable'
    & $pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $installDir 'uninstall.ps1') -Force -PurgeState
    if ($LASTEXITCODE -ne 0) { throw "desinstalação falhou: $LASTEXITCODE" }
    Assert-Integration (-not (Test-Path -LiteralPath $installDir)) 'diretório de instalação permaneceu.'
    Assert-Integration (-not (Test-Path -LiteralPath (Join-Path $env:ProgramData 'wufw'))) 'diretório de estado permaneceu.'
    Assert-Integration (Test-IntegrationProfileSnapshotEqual $expectedBaseline (Get-IntegrationProfileSnapshot)) 'desinstalação não restaurou exatamente o baseline.'
    Assert-Integration ($null -ne (Get-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) 'desinstalação removeu a regra externa sentinela.'
    Start-Sleep -Seconds 3
    Assert-Integration (-not (Test-Path -LiteralPath (Join-Path $env:ProgramData 'wufw'))) 'processo residual recriou o diretório de estado após a desinstalação.'
    $success = $true
}
catch {
    $failure = $_.Exception.ToString()
    Write-Error $failure
}
finally {
    if (-not $success) {
        try {
            if (Test-Path -LiteralPath $installedScript) {
                if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'wufw\etw-audit.json')) {
                    & $pwsh -NoLogo -NoProfile -File $installedScript --force etw disable
                }
                & $pwsh -NoLogo -NoProfile -File $installedScript --force unharden all
                & $pwsh -NoLogo -NoProfile -File (Join-Path $installDir 'uninstall.ps1') -Force -PurgeState
            }
        }
        catch {
            Write-Warning "Limpeza automática falhou; restaure o snapshot da VM: $($_.Exception.Message)"
        }
    }

    Remove-NetFirewallRule -Name $sentinelName -PolicyStore PersistentStore -ErrorAction SilentlyContinue
    if ($suiteProfileBefore) {
        try { Restore-IntegrationProfileSnapshot $suiteProfileBefore }
        catch {
            $success = $false
            if (-not $failure) { $failure = "Falha ao restaurar os perfis anteriores ao próprio teste: $($_.Exception.Message)" }
            Write-Warning $failure
        }
    }

    $result = [ordered]@{
        success = $success
        completedAt = (Get-Date).ToString('o')
        steps = @($steps)
        failure = $failure
    }
    [IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    Stop-Transcript | Out-Null
}

if (-not $success) { exit 1 }
exit 0
