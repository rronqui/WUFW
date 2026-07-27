#requires -Version 7.2
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'wufw'),
    [switch]$PurgeState,
    [switch]$KeepFirewallRules,
    [switch]$AcceptLockoutRisk,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$script:SetupNoColor = ([Environment]::GetEnvironmentVariable('NO_COLOR') -ne $null)

function Write-SetupMessage {
    param([string]$Message, [string]$Color = 'Gray')
    if ($script:SetupNoColor) { Write-Host $Message } else { Write-Host $Message -ForegroundColor $Color }
}

function Assert-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = [Security.Principal.WindowsPrincipal]::new($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Execute o desinstalador em um terminal PowerShell 7 elevado.'
    }
}

function Test-RemoteSession {
    if ($env:SESSIONNAME -like 'RDP-*' -or $env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY) { return $true }
    $sender = Get-Variable -Name PSSenderInfo -ErrorAction SilentlyContinue
    return [bool]($sender -and $sender.Value)
}

function Remove-PathEntry {
    param([string]$PathValue, [string]$Candidate)
    return (@($PathValue -split ';' | Where-Object {
        $_ -and $_.TrimEnd('\') -ine $Candidate.TrimEnd('\')
    }) -join ';')
}

if (-not $WhatIfPreference) { Assert-Administrator }
$resolvedInstall = [IO.Path]::GetFullPath($InstallDir)
$stateRoot = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'wufw'))
$manifestPath = Join-Path $resolvedInstall 'install-manifest.json'
$manifest = $null
if (Test-Path -LiteralPath $manifestPath) {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([int]$manifest.version -ne 1 -or -not $manifest.installDir -or
        [IO.Path]::GetFullPath("$($manifest.installDir)") -ne $resolvedInstall) {
        throw "o manifesto em '$manifestPath' não corresponde ao diretório solicitado; remoção recusada."
    }
}
elseif (Test-Path -LiteralPath $resolvedInstall -PathType Container) {
    # -InstallDir é entrada do usuário e a operação termina em remoção
    # recursiva. Sem manifesto, só aceitamos o conjunto mínimo inequívoco de
    # uma instalação/atualização legada do WUFW; um diretório arbitrário jamais
    # pode ser apagado apenas porque foi passado na linha de comando.
    $legacyMarkers = @('wufw.ps1', 'wufw.cmd', 'uninstall.ps1', 'uninstall.cmd')
    $missingMarkers = @($legacyMarkers | Where-Object {
        -not (Test-Path -LiteralPath (Join-Path $resolvedInstall $_) -PathType Leaf)
    })
    if ($missingMarkers.Count -gt 0) {
        throw "o diretório '$resolvedInstall' não contém um manifesto WUFW válido nem os arquivos mínimos de uma instalação; remoção recusada."
    }
}

if (-not $Force) {
    if ($KeepFirewallRules) {
        Write-SetupMessage 'ATENÇÃO: -KeepFirewallRules mantém regras WUFW e a configuração atual dos perfis; reinstale para voltar a administrá-las.' 'Yellow'
    }
    else { Write-SetupMessage 'A desinstalação restaura os perfis anteriores e preserva regras externas.' 'Yellow' }
    Write-SetupMessage "Resumo: remover regras=$(if($KeepFirewallRules){'não'}else{'sim'}); apagar estado=$(if($PurgeState){'sim'}else{'não'}); diretório='$resolvedInstall'." 'Yellow'
    $answer = Read-Host 'Continuar? (s/N)'
    if ($answer -notmatch '^[sSyY]$') {
        Write-SetupMessage 'Desinstalação cancelada. Nenhuma alteração foi realizada.' 'Yellow'
        exit 2
    }
}

 # Avisa se algum dashboard (porta padrão ou comum) parece ativo.
$dashboardPorts = @(8420, 8421, 8422, 18420, 18421, 18779)
$busyPorts = @()
foreach ($dashboardPort in $dashboardPorts) {
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $dashboardPort)
        $listener.Start()
        $listener.Stop()
    } catch {
        $busyPorts += $dashboardPort
    }
}
if ($busyPorts.Count -gt 0) {
    Write-SetupMessage ("AVISO: porta(s) {0} em uso. O dashboard pode estar ativo." -f ($busyPorts -join ', ')) 'Yellow'
    if (-not $Force) {
        $answer2 = Read-Host 'Feche o dashboard e tente novamente, ou use -Force para continuar. Continuar? (s/N)'
        if ($answer2 -notmatch '^[sSyY]$') {
            Write-SetupMessage 'Desinstalacao cancelada.' 'Yellow'
            exit 2
        }
    }
}

if ($KeepFirewallRules -and $PurgeState) {
    throw '-KeepFirewallRules não pode ser combinado com -PurgeState: as regras ficariam sem estado nem baseline de recuperação.'
}

if (-not $KeepFirewallRules -and (Test-RemoteSession) -and -not $AcceptLockoutRisk) {
    throw 'Remover regras durante sessão remota pode cortar o acesso. Use console local ou -AcceptLockoutRisk.'
}
if ($KeepFirewallRules -and (Get-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue)) {
    throw '-KeepFirewallRules não é permitido enquanto existirem regras limit: a tarefa dependeria do executável removido. Remova limit antes.'
}
if ($KeepFirewallRules -and @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'wufw-rollback-*').Count -gt 0) {
    throw '-KeepFirewallRules não é permitido enquanto houver rollback temporizado pendente. Confirme ou execute o rollback antes.'
}
if ($KeepFirewallRules -and (Get-ScheduledTask -TaskName 'wufw-temporary-rules' -ErrorAction SilentlyContinue)) {
    throw '-KeepFirewallRules não é permitido enquanto houver regras temporárias: sem o executável, elas não poderiam expirar com segurança. Revogue-as ou torne-as permanentes primeiro.'
}
if ($KeepFirewallRules) {
    $statePath = Join-Path $stateRoot 'state.json'
    if (Test-Path -LiteralPath $statePath) {
        try {
            $savedState = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if (@($savedState.rules | Where-Object expiresAt).Count -gt 0) {
                throw '-KeepFirewallRules não é permitido enquanto o estado contiver regras temporárias. Revogue-as primeiro.'
            }
        }
        catch {
            if ($_.Exception.Message -match 'regras temporárias') { throw }
            throw "não foi possível validar regras temporárias antes de manter o firewall: $($_.Exception.Message)"
        }
    }
}

if ($PSCmdlet.ShouldProcess('wufw', 'Desinstalar')) {
    $installedScript = Join-Path $resolvedInstall 'wufw.ps1'
    if (Test-Path -LiteralPath $installedScript) {
        & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --force unharden all
        if ($LASTEXITCODE -ne 0) { throw 'Não foi possível restaurar completamente o hardening; a desinstalação foi interrompida para preservar a recuperação.' }
        $hardeningPath = Join-Path $stateRoot 'hardening.json'
        if (Test-Path -LiteralPath $hardeningPath) {
            $hardening = Get-Content -LiteralPath $hardeningPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if (@($hardening.entries).Count -gt 0) {
                throw 'Ainda existem entradas não restauradas em hardening.json; a desinstalação foi interrompida.'
            }
        }
        $etwAuditPath = Join-Path $stateRoot 'etw-audit.json'
        if (Test-Path -LiteralPath $etwAuditPath) {
            & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --force etw disable
            if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $etwAuditPath)) {
                throw 'Não foi possível restaurar a auditoria ETW/WFP; a desinstalação foi interrompida e o manifesto foi preservado.'
            }
        }
        if (-not $KeepFirewallRules) {
            & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installedScript --force internal prepare-uninstall
            if ($LASTEXITCODE -ne 0) {
                throw 'Não foi possível desativar o WUFW e restaurar os perfis anteriores; a desinstalação foi interrompida.'
            }
        }
    }
    elseif (-not $KeepFirewallRules) {
        $profileBaselinePath = Join-Path $stateRoot 'profile-baseline.json'
        if (Test-Path -LiteralPath $profileBaselinePath) {
            $profileBaseline = Get-Content -LiteralPath $profileBaselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ([bool]$profileBaseline.active) {
                throw 'O executável instalado está ausente e existe um baseline ativo. Reinstale o WUFW no mesmo diretório antes de desinstalar para restaurar os perfis com segurança.'
            }
        }
    }

    if (-not $KeepFirewallRules) {
        Import-Module NetSecurity -ErrorAction Stop
        foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'wufw-rollback-*')) {
            Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        if (Get-ScheduledTask -TaskName 'wufw-temporary-rules' -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName 'wufw-temporary-rules' -Confirm:$false -ErrorAction Stop
        }
        Get-NetFirewallRule -Group 'wufw' -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule -ErrorAction Stop
        Get-NetFirewallRule -Group 'wufw-limit' -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule -ErrorAction Stop
        if (Get-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue
            $deadline = (Get-Date).AddSeconds(10)
            do {
                $watcherTask = Get-ScheduledTask -TaskName 'wufw-limit-watcher' -ErrorAction SilentlyContinue
                if (-not $watcherTask -or "$($watcherTask.State)" -ne 'Running') { break }
                Start-Sleep -Milliseconds 200
            } while ((Get-Date) -lt $deadline)
            Unregister-ScheduledTask -TaskName 'wufw-limit-watcher' -Confirm:$false -ErrorAction Stop
        }
        if (Test-Path -LiteralPath $installedScript) {
            $escapedScript = [regex]::Escape([IO.Path]::GetFullPath($installedScript))
            $orphanWatchers = @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'" -ErrorAction SilentlyContinue |
                Where-Object { "$($_.CommandLine)" -match $escapedScript -and "$($_.CommandLine)" -match 'internal\s+watch-limits' })
            foreach ($process in $orphanWatchers) {
                Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
            }
        }
    }

    if ($manifest -and $manifest.pathAdded) {
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        [Environment]::SetEnvironmentVariable('Path', (Remove-PathEntry $machinePath $resolvedInstall), 'Machine')
    }

    if ($PurgeState -and (Test-Path -LiteralPath $stateRoot)) {
        $expected = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'wufw'))
        if ($stateRoot -ne $expected -or $stateRoot -eq [IO.Path]::GetPathRoot($stateRoot)) { throw 'caminho de estado recusado por segurança.' }
        # history/, advisor.json e alerts.json saem com a árvore inteira.
        Remove-Item -LiteralPath $stateRoot -Recurse -Force
    }

    if (Test-Path -LiteralPath $resolvedInstall) {
        if ($resolvedInstall -eq [IO.Path]::GetPathRoot($resolvedInstall)) { throw 'caminho de instalação recusado por segurança.' }
        Remove-Item -LiteralPath $resolvedInstall -Recurse -Force
    }

    if ($KeepFirewallRules) {
        Write-SetupMessage 'wufw desinstalado com regras e perfis atuais mantidos por solicitação explícita.' 'Yellow'
    }
    else { Write-SetupMessage 'wufw desinstalado. Perfis anteriores restaurados e regras externas preservadas.' 'Green' }
    if (-not $PurgeState) { Write-SetupMessage "Estado preservado em $stateRoot" 'Cyan' }
}
