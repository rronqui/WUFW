#requires -Version 7.2
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Text.UTF8Encoding]::new($false)
$root = Split-Path -Parent $PSCommandPath
$main = Join-Path $root 'wufw.ps1'
$pass = 0; $fail = 0

function Test-Check {
    param([string]$Name, [scriptblock]$Body)
    try {
        if (& $Body) { Write-Host "ok    $Name" -ForegroundColor Green; $script:pass++ }
        else { Write-Host "FALHA $Name" -ForegroundColor Red; $script:fail++ }
    }
    catch { Write-Host "ERRO  $Name -> $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

foreach ($file in @('wufw.ps1', 'install.ps1', 'uninstall.ps1', 'test.ps1', 'integration-vm.ps1')) {
    Test-Check "parser: $file" {
        $tokens = $null; $errors = $null
        [Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file), [ref]$tokens, [ref]$errors) | Out-Null
        $errors.Count -eq 0
    }
}

$testData = Join-Path $env:TEMP ('wufw-tests-' + [guid]::NewGuid().ToString('N'))
$oldProgramData = $env:ProgramData

function New-TestRule {
    param(
        [Parameter(Mandatory)][string]$Id,
        [string]$Action = 'allow',
        [string]$Direction = 'in',
        [string]$Proto = 'tcp',
        [string]$ToPort = '8080',
        [string]$Program = $null,
        [string]$Service = $null,
        [string]$CreatedAt = $null,
        [string]$ExpiresAt = $null
    )
    return [ordered]@{
        id=$Id; action=$Action; direction=$Direction; iface=$null; log='none'
        proto=$Proto; from='any'; fromPort=$null; to='any'; toPort=$ToPort
        app=$null; comment=$null; profile='any'; interfaceType='any'
        program=$Program; service=$Service; createdAt=$CreatedAt; expiresAt=$ExpiresAt
    }
}

function Write-TestState {
    param([object[]]$Rules = @(), [int]$Version = 4)
    $stateDir = Join-Path $script:testData 'wufw'
    [IO.Directory]::CreateDirectory($stateDir) | Out-Null
    $state = [ordered]@{
        version=$Version; enabled=$false; ipv6=$true; logging='low'; appDefault='skip'
        knownApps=@(); limitSeconds=30; limitHits=6
        defaults=[ordered]@{incoming='deny';outgoing='allow';routed='deny'}
        generation=0; rules=@($Rules)
    }
    [IO.File]::WriteAllText(
        (Join-Path $stateDir 'state.json'),
        ($state | ConvertTo-Json -Depth 12),
        [Text.UTF8Encoding]::new($false)
    )
    return $state
}

try {
    $env:ProgramData = $testData

    Test-Check 'self-test interno' {
        & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main self-test | Out-Host
        $LASTEXITCODE -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $testData 'wufw'))
    }
    Test-Check 'dry-run recusa ação desconhecida' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run insert 1 typo 80/tcp 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'ação inválida'
    }
    Test-Check 'dry-run recusa máscara não contígua' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run allow from 10.0.0.1/255.0.255.0 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'não contígua'
    }
    Test-Check 'dry-run enable não grava estado' {
        & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run enable | Out-Null
        $LASTEXITCODE -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'formas de versão pública são equivalentes' {
        $expected = 'wufw 1.3.1' # x-release-please-version
        $values = @(
            (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --version | Out-String).Trim(),
            (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main -version | Out-String).Trim(),
            (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main version | Out-String).Trim()
        )
        @($values | Select-Object -Unique).Count -eq 1 -and $values[0] -eq $expected -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw'))
    }
    Test-Check 'dry-run de regra inativa compila regra desabilitada' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run allow 8080/tcp 2>&1 | Out-String
        $LASTEXITCODE -eq 0 -and $out -match '-Enabled False' -and
        $out -match 'perfis globais seriam preservados/restaurados' -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'código não desabilita perfis globais explicitamente' {
        $source = Get-Content -LiteralPath $main -Raw -Encoding UTF8
        $source -notmatch '(?is)Set-NetFirewallProfile.{0,300}-Enabled\s+(["'']?False["'']?)'
    }
    Test-Check 'ajuda descreve baseline e disable isolado' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help status | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'profile-baseline\.json' -and
        $out -match 'nunca desliga globalmente'
    }
    Test-Check 'ajuda ETW disponível' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help monitor | Out-String
        $LASTEXITCODE -eq 0 -and $out -match '--source file\|etw' -and
        $out -match '5156/5157' -and $out -match '--auto-enable'
    }
    Test-Check 'ajuda ETW descreve restauração segura' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help etw | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'etw-audit\.json' -and
        $out -match 'wufw etw disable' -and $out -match 'GPO'
    }
    Test-Check 'ajuda inicial usa divulgação progressiva e caminho seguro' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help | Out-String
        $lines = @($out -split "`r?`n").Count
        $LASTEXITCODE -eq 0 -and $lines -le 55 -and $out -match 'COMECE COM SEGURANÇA' -and
        $out -match 'wufw doctor' -and $out -match 'wufw help allow' -and $out -match 'help all'
    }
    Test-Check 'ajuda contextual aceita nomes de comandos' {
        $rules = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help allow | Out-String
        $reports = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help show | Out-String
        $install = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help uninstall | Out-String
        $LASTEXITCODE -eq 0 -and $rules -match '^REGRAS' -and $reports -match '^RELATÓRIOS SHOW' -and
        $install -match '^INSTALAÇÃO E DESINSTALAÇÃO'
    }
    Test-Check 'help funciona antes ou depois do comando' {
        $before = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --help status | Out-String
        $after = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main status --help | Out-String
        $short = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main -h status | Out-String
        $LASTEXITCODE -eq 0 -and $before -match '^STATUS E POLÍTICA EFETIVA' -and
        $before -eq $after -and $before -eq $short
    }
    Test-Check 'help all cobre opções, schema, recuperação e troubleshooting' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help all | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'OPÇÕES GLOBAIS E CONFIRMAÇÕES' -and
        $out -match 'SCHEMA DECLARATIVO v4' -and $out -match 'limitSeconds=5\.\.3600' -and
        $out -match 'SAÍDA JSON' -and $out -match 'SOLUÇÃO DE PROBLEMAS' -and
        $out -match 'INSTALAÇÃO E DESINSTALAÇÃO' -and
        $out -match 'REGRAS TEMPORÁRIAS' -and $out -match 'APRENDIZAGEM SUPERVISIONADA' -and
        $out -match 'AUDITORIA PROFUNDA E LIMPEZA'
    }
    Test-Check 'help contextual cobre as três novas famílias com decisões de segurança' {
        $temporary = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help temporary | Out-String
        $learn = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help learn | Out-String
        $audit = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help cleanup | Out-String
        $LASTEXITCODE -eq 0 -and $temporary -match '--expires-in' -and
        $temporary -match 'SYSTEM' -and $temporary -match 'boot' -and
        $learn -match 'Nenhuma sugestão.*automaticamente' -and $learn -match 'auditoria de falhas' -and
        $audit -match 'conservadora' -and $audit -match 'regras externas'
    }
    Test-Check 'referência técnica cobre todos os comandos públicos e campos de estado' {
        $reference = Get-Content -LiteralPath (Join-Path $root 'REFERENCE.md') -Raw -Encoding UTF8
        $commands = @('enable','disable','reload','reset','status','show','default','allow','deny','reject','limit','insert','prepend','delete','temporary','learn','cleanup','logging','app','doctor','explain','validate','diff','export','apply','import','snapshot','init','suggest','recovery','confirm','rollback','harden','unharden','log path','log tail','log follow','monitor','etw','limit-watcher','self-test','version','help','advisor','mcp','--dashboard')
        $fields = @('version','enabled','ipv6','logging','appDefault','knownApps','limitSeconds','limitHits','defaults','generation','rules','interfaceType','program','service','createdAt','expiresAt')
        @($commands | Where-Object { $reference -notmatch [regex]::Escape($_) }).Count -eq 0 -and
        @($fields | Where-Object { $reference -notmatch [regex]::Escape($_) }).Count -eq 0 -and
        $reference -match '-KeepFirewallRules' -and $reference -match '-WhatIf' -and
        $reference -match 'GPO/MDM reais'
    }
    Test-Check 'show listening em JSON não mistura tabela com envelope' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json show listening | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.schemaVersion -eq 1 -and $obj.command -eq 'show' -and
        $null -ne $obj.data -and @($obj.data).Count -gt 0
    }
    Test-Check 'comandos contínuos recusam JSON em envelope válido' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json monitor | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 1 -and -not $obj.ok -and $obj.exitCode -eq 1 -and
        $obj.messages[0].message -match 'interativos/contínuos'
    }
    Test-Check 'log tail finito devolve eventos estruturados em JSON' {
        $log = Join-Path $testData 'tail-firewall.log'
        [IO.Directory]::CreateDirectory($testData) | Out-Null
        [IO.File]::WriteAllText($log,"2026-07-22 09:15:00 DROP TCP 203.0.113.9 10.0.0.2 50000 445 60 S 1 0 64240 - - - RECEIVE`n",[Text.UTF8Encoding]::new($false))
        $oldLog=$env:WUFW_LOG; $env:WUFW_LOG=$log
        try { $raw=& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json log tail --source file --lines 10 | Out-String; $obj=$raw|ConvertFrom-Json }
        finally {$env:WUFW_LOG=$oldLog}
        $LASTEXITCODE -eq 0 -and $obj.data.source -eq 'file' -and $obj.data.returned -eq 1 -and
        $obj.data.entries[0].Action -eq 'DROP' -and $obj.data.entries[0].DstPort -eq '445'
    }
    Test-Check 'harden dry-run em JSON não mistura tabela com envelope' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run harden incoming | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.ok -and $obj.command -eq 'harden' -and
        ($null -eq $obj.data -or [bool]$obj.data.dryRun)
    }
    Test-Check 'auto-enable é recusado fora de uma leitura ETW' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main log path --auto-enable 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'exige --source etw'
    }
    Test-Check 'saída JSON de versão é um envelope único' {
        $expected = '1.3.1' # x-release-please-version
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --version | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.schemaVersion -eq 1 -and $obj.ok -and
        $obj.command -eq 'version' -and $obj.data.version -eq $expected
    }
    Test-Check 'version.txt casa com a versão pública' {
        $vf = Join-Path $root 'version.txt'
        $txt = if (Test-Path -LiteralPath $vf) { (Get-Content -LiteralPath $vf -Raw).Trim() } else { $null }
        $cli = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --version | Out-String).Trim()
        $txt -and $cli -eq "wufw $txt"
    }
    Test-Check 'docs não mencionam a versão atual sem marker do release-please' {
        # Duplicatas manuais de versão envelhecem a cada release e confundem.
        # A versão atual só pode aparecer em linha marcada com
        # x-release-please-version (mantida pelo release-please). CHANGELOG,
        # UX-REVIEW e os próprios testes ficam fora da varredura por serem
        # registros históricos ou expectações.
        $cli = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --version | Out-String).Trim()
        $ver = ($cli -replace '^wufw\s+', '').Trim()
        $offenders = @()
        foreach ($doc in @('README.md', 'REFERENCE.md', 'SECURITY.md', 'wufw.ps1')) {
            $path = Join-Path $root $doc
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $lineNo = 0
            foreach ($line in ([IO.File]::ReadAllLines($path, [Text.Encoding]::UTF8))) {
                $lineNo++
                if ($line.Contains('x-release-please-version')) { continue }
                if ($line.Contains($ver)) { $offenders += "${doc}:${lineNo}" }
            }
        }
        if (@($offenders).Count -gt 0) { Write-Host ("  sem marker: " + ($offenders -join ', ')) -ForegroundColor Yellow }
        @($offenders).Count -eq 0
    }
    Test-Check 'opção global malformada usa código 2 e JSON válido' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --confirm-within abc enable | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 2 -and -not $obj.ok -and $obj.exitCode -eq 2 -and
        $obj.messages[0].message -match 'segundos inteiros'
    }
    Test-Check 'dry-run compila escopos nativos' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run allow 443/tcp profile private,domain interface-type wireless program C:\Windows\System32\svchost.exe service Dnscache 2>&1 | Out-String
        $LASTEXITCODE -eq 0 -and $out -match '-Profile Private,Domain' -and
        $out -match '-InterfaceType Wireless' -and $out -match '-Program C:\\Windows' -and
        $out -match '-Service Dnscache'
    }
    Test-Check 'validate migra estado legado sem gravar ProgramData' {
        $fixture = Join-Path $testData 'legacy.json'
        [IO.Directory]::CreateDirectory($testData) | Out-Null
        $legacy = [ordered]@{version=2;enabled=$false;ipv6=$true;logging='low';appDefault='skip';knownApps=@();limitSeconds=30;limitHits=6;defaults=@{incoming='deny';outgoing='allow';routed='deny'};generation=0;rules=@(@{action='allow';direction='in';iface=$null;log='none';proto='tcp';from='any';fromPort=$null;to='any';toPort='8080';app=$null;comment=$null})}
        [IO.File]::WriteAllText($fixture,($legacy|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json validate $fixture | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.data.valid -and $obj.data.rules -eq 1 -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'validate recusa tipos JSON que mudariam a política por coerção' {
        $fixture = Join-Path $testData 'invalid-types.json'
        $state = Write-TestState
        $state.enabled = 'false'
        [IO.File]::WriteAllText($fixture,($state|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
        Remove-Item -LiteralPath (Join-Path $testData 'wufw') -Recurse -Force
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main validate $fixture 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'booleano JSON'
    }
    Test-Check 'estado persistido vazio falha fechado' {
        $stateDir = Join-Path $testData 'wufw'
        [IO.Directory]::CreateDirectory($stateDir) | Out-Null
        [IO.File]::WriteAllText((Join-Path $stateDir 'state.json'), '', [Text.UTF8Encoding]::new($false))
        try {
            $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main status 2>&1 | Out-String
            $LASTEXITCODE -eq 1 -and $out -match 'estado corrompido' -and $out -match 'vazio'
        }
        finally {
            Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Test-Check 'init apenas visualiza e não grava estado' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json init web-server | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and -not $obj.data.applied -and @($obj.data.desired.rules).Count -eq 2 -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'doctor somente leitura não cria armazenamento' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json doctor | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -in @(0,3) -and $obj.data.checks.Count -ge 8 -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'suggest lê log sintético sem aplicar regra' {
        $log = Join-Path $testData 'firewall.log'
        [IO.File]::WriteAllText($log,"2026-07-22 09:15:00 DROP TCP 203.0.113.9 10.0.0.2 50000 445 60 S 1 0 64240 - - - RECEIVE`n",[Text.UTF8Encoding]::new($false))
        $oldLog=$env:WUFW_LOG; $env:WUFW_LOG=$log
        try { $raw=& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json suggest --source file --lines 10 | Out-String; $obj=$raw|ConvertFrom-Json }
        finally {$env:WUFW_LOG=$oldLog}
        $LASTEXITCODE -eq 0 -and $obj.data.drops -eq 1 -and $obj.data.suggestions[0].rule -match 'port 445' -and
        $obj.data.suggestions[0].rule -match '^allow in to 10\.0\.0\.2' -and
        -not (Test-Path -LiteralPath (Join-Path $testData 'wufw\state.json'))
    }
    Test-Check 'opção global desconhecida usa código 2 e orientação contextual' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --jsoon status | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 2 -and -not $obj.ok -and $obj.exitCode -eq 2 -and
        $obj.messages[0].message -match 'opção global desconhecida' -and
        $obj.messages[0].message -match 'help options'
    }
    Test-Check 'erro de digitação sugere o comando mais próximo' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main statsu 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match "Você quis dizer 'wufw status'" -and
        $out -match 'wufw help'
    }
    Test-Check 'status recusa modo inválido sem ignorar entrada' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main status banana 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'modo de status inválido' -and
        $out -match 'status verbose' -and $out -match 'status numbered'
    }
    Test-Check 'comandos simples recusam argumentos excedentes' {
        $status = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main status verbose ignorado 2>&1 | Out-String
        $statusExit = $LASTEXITCODE
        $version = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main version ignorado 2>&1 | Out-String
        $versionExit = $LASTEXITCODE
        $statusExit -eq 1 -and $status -match 'uso: wufw status' -and
        $versionExit -eq 1 -and $version -match 'uso: wufw version'
    }
    Test-Check 'JSON nunca abre confirmação interativa' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json reset | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 1 -and -not $obj.ok -and
        $obj.messages[0].message -match 'não interativo' -and
        $obj.messages[0].message -match '--dry-run' -and
        $obj.messages[0].message -match '--force'
    }
    Test-Check 'adição dry-run fornece resultado JSON acionável' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run allow 8443/tcp | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.ok -and $obj.data.changed -and $obj.data.dryRun -and
        $obj.data.operation -eq 'add' -and $obj.data.number -eq 1 -and
        $obj.data.id -match '^r-' -and $obj.data.rule -match '8443'
    }
    Test-Check 'regra temporária dry-run expõe ciclo de vida sem gravar estado' {
        $before = [DateTimeOffset]::UtcNow
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run allow 8444/tcp --expires-in 5m | Out-String
        $after = [DateTimeOffset]::UtcNow
        $obj = $raw | ConvertFrom-Json
        $expires = [DateTimeOffset]$obj.data.expiresAt
        $created = [DateTimeOffset]$obj.data.createdAt
        $LASTEXITCODE -eq 0 -and $obj.ok -and $obj.data.temporary -and
        $obj.data.rule -match '--until' -and $created -ge $before.AddSeconds(-2) -and
        $created -le $after.AddSeconds(2) -and $expires -ge $before.AddMinutes(4.9) -and
        $expires -le $after.AddMinutes(5.1)
    }
    Test-Check 'regras temporárias recusam duração insegura e expiração ambígua' {
        $short = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run allow 8444/tcp --expires-in 5s 2>&1 | Out-String
        $shortExit = $LASTEXITCODE
        $dual = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dry-run allow 8444/tcp --expires-in 5m --until 2030-01-01T00:00:00Z 2>&1 | Out-String
        $dualExit = $LASTEXITCODE
        $shortExit -eq 1 -and $short -match '30 segundos' -and
        $dualExit -eq 1 -and $dual -match 'somente uma expiração'
    }
    Test-Check 'perfis de aplicação possuem lista estruturada em JSON' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json app list | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.ok -and @($obj.data).Count -gt 5 -and
        $null -ne $obj.data[0].name -and $null -ne $obj.data[0].ports
    }
    Test-Check 'status inativo mantém regras declaradas visíveis' {
        $stateDir = Join-Path $testData 'wufw'
        [IO.Directory]::CreateDirectory($stateDir) | Out-Null
        $state = [ordered]@{
            version=3; enabled=$false; ipv6=$true; logging='low'; appDefault='skip'; knownApps=@()
            limitSeconds=30; limitHits=6
            defaults=[ordered]@{incoming='deny';outgoing='allow';routed='deny'}; generation=0
            rules=@([ordered]@{
                id='r-1234567890abcdef'; action='allow'; direction='in'; iface=$null; log='none'
                proto='tcp'; from='any'; fromPort=$null; to='any'; toPort='8080'; app=$null
                comment='teste UX'; profile='any'; interfaceType='any'; program=$null; service=$null
            })
        }
        [IO.File]::WriteAllText((Join-Path $stateDir 'state.json'),($state|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main status | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'Status do WUFW: inativo' -and
        $out -match 'não afetam o tráfego' -and $out -match '8080/tcp'
    }
    Test-Check 'schema v3 é normalizado com ciclo de vida opcional' {
        $legacyRule = New-TestRule -Id 'r-legacy0000000001' -ToPort '8181'
        [void]$legacyRule.Remove('createdAt')
        [void]$legacyRule.Remove('expiresAt')
        Write-TestState -Rules @($legacyRule) -Version 3 | Out-Null
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json status | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.ok -and $obj.data.stateVersion -eq 3 -and
        $null -eq $obj.data.rules[0].createdAt -and $null -eq $obj.data.rules[0].expiresAt
    }
    Test-Check 'temporary list calcula expiração e mantém leitura estruturada' {
        $created = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o')
        $expires = [DateTimeOffset]::UtcNow.AddMinutes(9).ToString('o')
        Write-TestState -Rules @(
            (New-TestRule -Id 'r-temporary0000001' -ToPort '8282' -CreatedAt $created -ExpiresAt $expires),
            (New-TestRule -Id 'r-permanent0000001' -ToPort '8383')
        ) | Out-Null
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json temporary list | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $obj.data.count -eq 1 -and
        $obj.data.rules[0].id -eq 'r-temporary0000001' -and
        -not $obj.data.rules[0].expired -and $obj.data.rules[0].remainingSeconds -gt 500
    }
    Test-Check 'doctor deep e show detectam apenas achados comprováveis' {
        $pastCreated = [DateTimeOffset]::UtcNow.AddHours(-2).ToString('o')
        $pastExpired = [DateTimeOffset]::UtcNow.AddHours(-1).ToString('o')
        Write-TestState -Rules @(
            (New-TestRule -Id 'r-auditbase0000001' -ToPort '8080'),
            (New-TestRule -Id 'r-auditdupe0000001' -ToPort '8080'),
            (New-TestRule -Id 'r-auditshadow00001' -Action 'deny' -ToPort '8080'),
            (New-TestRule -Id 'r-auditorphan00001' -ToPort '9090' -Program 'C:\wufw-tests\definitely-missing.exe'),
            (New-TestRule -Id 'r-auditexpired0001' -ToPort '7070' -CreatedAt $pastCreated -ExpiresAt $pastExpired)
        ) | Out-Null
        $doctorRaw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json doctor --deep | Out-String
        $doctorExit = $LASTEXITCODE
        $doctor = $doctorRaw | ConvertFrom-Json
        $shadowRaw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json show shadowed | Out-String
        $shadow = $shadowRaw | ConvertFrom-Json
        $doctorExit -eq 3 -and @($doctor.data.deepAudit.declared.duplicates).Count -eq 1 -and
        @($doctor.data.deepAudit.declared.orphanedPrograms).Count -eq 1 -and
        @($doctor.data.deepAudit.declared.expired).Count -eq 1 -and
        @($shadow.data).Count -ge 1 -and @($shadow.data.ruleId) -contains 'r-auditshadow00001'
    }
    Test-Check 'cleanup safe dry-run é conservador e nunca grava o estado' {
        $statePath = Join-Path $testData 'wufw\state.json'
        $before = [IO.File]::ReadAllText($statePath)
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run cleanup safe | Out-String
        $obj = $raw | ConvertFrom-Json
        $after = [IO.File]::ReadAllText($statePath)
        $LASTEXITCODE -eq 0 -and $obj.data.changed -and $obj.data.selection -eq 'safe' -and
        @($obj.data.removedIds).Count -eq 3 -and
        @($obj.data.removedIds) -contains 'r-auditdupe0000001' -and
        @($obj.data.removedIds) -contains 'r-auditorphan00001' -and
        @($obj.data.removedIds) -contains 'r-auditexpired0001' -and
        @($obj.data.removedIds) -notcontains 'r-auditshadow00001' -and $before -eq $after
    }
    Test-Check 'learn revisa janela sintética e aplica somente seleção em dry-run' {
        Write-TestState | Out-Null
        $learnDir = Join-Path $testData 'wufw\learn'
        [IO.Directory]::CreateDirectory($learnDir) | Out-Null
        $eventTime = Get-Date
        $log = Join-Path $testData 'learn-firewall.log'
        [IO.File]::WriteAllText(
            $log,
            "$($eventTime.ToString('yyyy-MM-dd HH:mm:ss')) DROP TCP 203.0.113.25 10.0.0.8 53000 445 60 S 1 0 64240 - - - RECEIVE`n",
            [Text.UTF8Encoding]::new($false)
        )
        $session = [ordered]@{
            version=1; id='l-test000000000001'; source='file'; status='stopped'
            startedAt=([DateTimeOffset]$eventTime.AddMinutes(-1)).ToUniversalTime().ToString('o')
            plannedEndAt=([DateTimeOffset]$eventTime.AddMinutes(2)).ToUniversalTime().ToString('o')
            endedAt=([DateTimeOffset]$eventTime.AddMinutes(1)).ToUniversalTime().ToString('o')
            createdBy='test'
        }
        [IO.File]::WriteAllText((Join-Path $learnDir 'session.json'),($session|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
        $oldLog = $env:WUFW_LOG
        $env:WUFW_LOG = $log
        try {
            $reviewRaw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run learn review | Out-String
            $reviewExit = $LASTEXITCODE
            $review = $reviewRaw | ConvertFrom-Json
            [IO.File]::WriteAllText((Join-Path $learnDir 'review.json'),($review.data|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
            $applyRaw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run learn apply 1 | Out-String
            $applyExit = $LASTEXITCODE
            $apply = $applyRaw | ConvertFrom-Json
        }
        finally { $env:WUFW_LOG = $oldLog }
        $reviewExit -eq 0 -and $review.data.examined -eq 1 -and
        @($review.data.suggestions).Count -eq 1 -and $review.data.suggestions[0].risk -eq 'high' -and
        $review.data.suggestions[0].rule -match 'from 203\.0\.113\.25' -and
        $applyExit -eq 0 -and $apply.data.changed -and $apply.data.dryRun -and
        @($apply.data.applied).Count -eq 1 -and
        @((Get-Content (Join-Path $testData 'wufw\state.json') -Raw | ConvertFrom-Json).rules).Count -eq 0
    }
    Test-Check 'learn rejeita revisão obsoleta quando o estado muda' {
        $state = Write-TestState -Rules @((New-TestRule -Id 'r-statechanged00001' -ToPort '9999'))
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dry-run learn apply 1 | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 1 -and -not $obj.ok -and
        $obj.messages[0].message -match 'estado mudou depois da revisão' -and
        @((Get-Content (Join-Path $testData 'wufw\state.json') -Raw | ConvertFrom-Json).rules).Count -eq 1
    }
    Test-Check '--deep é recusado fora de doctor com código de entrada' {
        $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json status --deep | Out-String
        $obj = $raw | ConvertFrom-Json
        $LASTEXITCODE -eq 2 -and -not $obj.ok -and $obj.exitCode -eq 2 -and
        $obj.messages[0].message -match 'somente.*doctor|só é válido com doctor'
    }
    Test-Check 'monitor redirecionado orienta alternativa não interativa' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main monitor 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'console interativo' -and $out -match 'wufw log follow' -and
        $out -match 'wufw log summary'
    }
    Test-Check 'log summary espelha o painel em envelope JSON' {
        $log = Join-Path $testData 'summary-firewall.log'
        [IO.Directory]::CreateDirectory($testData) | Out-Null
        $content = "2026-07-22 09:15:00 DROP TCP 203.0.113.9 10.0.0.2 50000 445 60 S 1 0 64240 - - - RECEIVE`n" +
            "2026-07-22 09:15:01 ALLOW TCP 10.0.0.2 1.1.1.1 50001 443 60 - 0 0 0 - - - SEND`n"
        [IO.File]::WriteAllText($log, $content, [Text.UTF8Encoding]::new($false))
        $oldLog = $env:WUFW_LOG; $env:WUFW_LOG = $log
        try {
            $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json log summary --source file --window 3600 | Out-String
            $obj = $raw | ConvertFrom-Json
        }
        finally { $env:WUFW_LOG = $oldLog }
        $LASTEXITCODE -eq 0 -and $obj.ok -and $obj.data.totals.total -eq 2 -and
        $obj.data.totals.inbound.dropped -eq 1 -and $obj.data.totals.outbound.allowed -eq 1 -and
        @($obj.data.topFlows).Count -eq 2 -and @($obj.data.topFlows.port) -contains '445' -and
        @($obj.data.topFlows.service) -contains 'SMB' -and @($obj.data.alerts).Count -eq 0
    }
    Test-Check 'log summary humano imprime tabela de fluxos' {
        $log = Join-Path $testData 'summary-firewall.log'
        $oldLog = $env:WUFW_LOG; $env:WUFW_LOG = $log
        try { $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main log summary --source file --window 3600 2>&1 | Out-String }
        finally { $env:WUFW_LOG = $oldLog }
        $LASTEXITCODE -eq 0 -and $out -match 'ORIGEM' -and $out -match '445' -and
        $out -match 'SMB' -and $out -match 'IN '
    }
    Test-Check 'log tail aceita listas de portas, protocolos e exclusão' {
        $log = Join-Path $testData 'summary-firewall.log'
        $oldLog = $env:WUFW_LOG; $env:WUFW_LOG = $log
        try {
            $raw = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json log tail --source file --port 80,443,445 --proto tcp,udp --not-port 53 --lines 10 | Out-String
            $obj = $raw | ConvertFrom-Json
        }
        finally { $env:WUFW_LOG = $oldLog }
        $LASTEXITCODE -eq 0 -and $obj.data.returned -eq 2
    }
    Test-Check 'opções de contexto do monitor são recusadas fora dele' {
        $app = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main log tail --app chrome 2>&1 | Out-String
        $appExit = $LASTEXITCODE
        $record = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main log tail --record x.jsonl 2>&1 | Out-String
        $recordExit = $LASTEXITCODE
        $appExit -eq 1 -and $app -match 'exige --source etw' -and
        $recordExit -eq 1 -and $record -match 'exclusivo do monitor'
    }
    Test-Check 'log summary --top 0 devolve a agregação completa em JSON' {
        $log = Join-Path $testData 'top-firewall.log'
        $content = (1..25 | ForEach-Object { "2026-07-22 09:15:$('{0:d2}' -f $_) DROP TCP 203.0.113.$_ 10.0.0.2 50000 $(6000 + $_) 60 S 1 0 64240 - - - RECEIVE" }) -join "`n"
        [IO.File]::WriteAllText($log, "$content`n", [Text.UTF8Encoding]::new($false))
        $oldLog = $env:WUFW_LOG; $env:WUFW_LOG = $log
        try {
            $default = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json log summary --window 3600 | Out-String) | ConvertFrom-Json
            $all = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json log summary --window 3600 --top 0 | Out-String) | ConvertFrom-Json
        }
        finally { $env:WUFW_LOG = $oldLog }
        $LASTEXITCODE -eq 0 -and @($default.data.topFlows).Count -eq 20 -and
        $default.data.top -eq 20 -and
        $default.data.flowCount -eq 25 -and @($all.data.topFlows).Count -eq 25 -and
        $all.data.top -eq 0
    }
    Test-Check '--top é recusado fora do log summary' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main log tail --top 5 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'exclusivo de log summary'
    }
    Test-Check 'ajuda do monitor documenta visões, drill-down e summary' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help monitor | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'VISÕES' -and $out -match 'fluxos' -and
        $out -match '--record' -and $out -match 'log summary' -and $out -match 'nunca aplica'
    }
    Test-Check 'acessibilidade por NO_COLOR cobre ferramenta e instaladores' {
        $source = Get-Content -LiteralPath $main -Raw -Encoding UTF8
        $installer = Get-Content -LiteralPath (Join-Path $root 'install.ps1') -Raw -Encoding UTF8
        $uninstaller = Get-Content -LiteralPath (Join-Path $root 'uninstall.ps1') -Raw -Encoding UTF8
        $source -match "GetEnvironmentVariable\('NO_COLOR'\)" -and
        $installer -match "GetEnvironmentVariable\('NO_COLOR'\)" -and
        $uninstaller -match "GetEnvironmentVariable\('NO_COLOR'\)"
    }
    Test-Check 'instalador mantém autoteste detalhado somente em falha' {
        $installer = Get-Content -LiteralPath (Join-Path $root 'install.ps1') -Raw -Encoding UTF8
        $installer -match 'Validando o pacote em ambiente temporário' -and
        $installer -match 'Validação interna: aprovada' -and
        $installer -match '\$selfTestOutput' -and $installer -notmatch 'self-test\s*\|\s*Out-Host'
    }
    Test-Check 'auditoria UX documenta critérios, automação e limites' {
        $ux = Get-Content -LiteralPath (Join-Path $root 'UX-REVIEW.md') -Raw -Encoding UTF8
        $ux -match 'Resultado da auditoria' -and $ux -match 'Acessibilidade' -and
        $ux -match 'Não interatividade' -and $ux -match 'Limites deliberados' -and
        $ux -match 'Verificação contra regressões' -and
        # A regra das DUAS condições é o que separa exposição real de alarme
        # falso; se sair do doc, sai também o critério que o painel aplica.
        $ux -match 'Exposição' -and $ux -match 'as duas condições'
    }
    Test-Check 'wufw --dashboard --json retorna erro envelope' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json --dashboard 2>&1 | Out-String
        $LASTEXITCODE -eq 1 -and $out -match 'não é suportado'
    }
    Test-Check 'wufw --dashboard-port 9090 sem --dashboard retorna erro' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dashboard-port 9090 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match 'só é válido com --dashboard'
    }
    Test-Check 'wufw --no-open sem --dashboard retorna erro' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --no-open 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match 'só é válido com --dashboard'
    }
    Test-Check 'wufw --ai-endpoint http://x sem --dashboard retorna erro' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --ai-endpoint http://x 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match 'só é válido com --dashboard'
    }
    Test-Check 'wufw --dashboard --dashboard-port 80 retorna erro' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dashboard --dashboard-port 80 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match '1024'
    }
    Test-Check 'wufw help dashboard mostra documentação' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help dashboard 2>&1 | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'DASHBOARD WEB' -and $out -match 'advisor'
    }
    Test-Check 'wufw help mcp documenta transporte, escopo e privacidade' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main help mcp 2>&1 | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'MCP SERVER SOMENTE LEITURA' -and
        $out -match 'stdio' -and $out -match '(?s)summary.+redacted.+full-local'
    }
    Test-Check 'wufw mcp recusa privacidade inválida' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main mcp --privacy irrestrita 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match 'summary\|redacted\|full-local'
    }
    Test-Check 'wufw --json mcp é recusado sem contaminar JSON-RPC' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --json mcp 2>&1 | Out-String
        $exit = $LASTEXITCODE
        $obj = $out | ConvertFrom-Json
        $exit -eq 2 -and $obj.ok -eq $false -and
        "$($obj.messages[0].message)" -match 'stdout.+JSON-RPC'
    }
    Test-Check 'MCP stdio negocia, lista, consulta e limita privacidade sem ruído' {
        $requests = @(
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'
            '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status","arguments":{"privacy":"full-local"}}}'
            '{"jsonrpc":"2.0","id":4,"method":"resources/list","params":{}}'
            '{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"wufw://capabilities"}}'
        )
        $raw = @($requests | & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main mcp --privacy redacted 2>&1)
        $exit = $LASTEXITCODE
        $parsed = @()
        $valid = $true
        foreach ($line in $raw) {
            try { $parsed += ($line | ConvertFrom-Json -Depth 40 -ErrorAction Stop) }
            catch { $valid = $false }
        }
        $init = $parsed | Where-Object id -eq 1
        $tools = $parsed | Where-Object id -eq 2
        $status = $parsed | Where-Object id -eq 3
        $resources = $parsed | Where-Object id -eq 4
        $read = $parsed | Where-Object id -eq 5
        $exit -eq 0 -and $valid -and $parsed.Count -eq 5 -and
        $init.result.protocolVersion -eq '2025-11-25' -and
        @($tools.result.tools).Count -eq 11 -and
        -not @($tools.result.tools | Where-Object { -not $_.annotations.readOnlyHint -or $_.annotations.destructiveHint }).Count -and
        $status.result.isError -eq $false -and $status.result.structuredContent.privacy -eq 'redacted' -and
        @($resources.result.resources).Count -eq 10 -and
        $read.result.contents[0].mimeType -eq 'application/json'
    }
    Test-Check 'MCP retorna erro JSON-RPC para entrada malformada' {
        $raw = @('{nao-json}' | & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main mcp 2>&1)
        $obj = "$($raw[0])" | ConvertFrom-Json
        $LASTEXITCODE -eq 0 -and $raw.Count -eq 1 -and $obj.error.code -eq -32700
    }
    Test-Check 'wufw advisor show sem config mostra não configurado' {
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main advisor show 2>&1 | Out-String
        $LASTEXITCODE -eq 0 -and $out -match 'não configurado'
    }
    Test-Check 'wufw --dashboard-port 8420 sem --dashboard retorna erro' {
        # A validação comparava com o default e deixava passar justamente 8420.
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $main --dashboard-port 8420 2>&1 | Out-String
        $LASTEXITCODE -eq 2 -and $out -match 'só é válido com --dashboard'
    }
    Test-Check 'wufw funciona sem a pasta dashboard/' {
        # Sem guarda, o dot-source de notifications.ps1/advisor.ps1 derrubava
        # TODO comando já no carregamento do script.
        $solo = Join-Path $env:TEMP ('wufw-solo-' + [guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $solo -Force)
        try {
            Copy-Item -LiteralPath $main -Destination (Join-Path $solo 'wufw.ps1') -Force
            $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $solo 'wufw.ps1') --version 2>&1 | Out-String
            $okVersao = ($LASTEXITCODE -eq 0 -and $out -match '^wufw\s+\d+\.\d+\.\d+')
            $outAdv = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $solo 'wufw.ps1') advisor show 2>&1 | Out-String
            $okAviso = ($LASTEXITCODE -ne 0 -and $outAdv -match 'instalação incompleta')
            $okVersao -and $okAviso
        } finally { Remove-Item -LiteralPath $solo -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Test-Check 'dashboard escolhe a fonte de telemetria e justifica' {
        # O painel fixava Source='file' em tres pontos: o pfirewall.log nao traz
        # o executavel, entao a aba Apps nascia morta e todo fluxo era um IP
        # anonimo. A escolha agora e resolvida, e nunca silenciosa.
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $srv)) { return $false }
        $src = Get-Content -LiteralPath $srv -Raw
        $temResolver = $src -match 'function Resolve-WufwDashboardSource'
        # Coletor, blind spots e fallback de /api/logs seguem a fonte resolvida.
        $coletorOk = $src -match '\$filter = @\{ Source = "\$\(\$Shared\.Source\)" \}'
        $blindOk   = $src -match 'Get-WufwMonitorBlindSpots -Source "\$\(\$Shared\.Source\)"'
        $tailOk    = $src -match 'Read-WufwDashboardLogTail -Source "\$\(\$Shared\.Source\)"'
        # Auditoria WFP desligada => ETW nao produz evento algum; trocar para
        # ETW nesse estado esvaziaria o painel. Tem de continuar em arquivo.
        $guardaFlags = $src -match '\(\$flags -band 3\) -eq 0'
        # E a queda para arquivo tem de aparecer como ponto cego.
        $avisoOk = $src -match 'Fluxos sem atribuição de processo|sourceReason'
        $temResolver -and $coletorOk -and $blindOk -and $tailOk -and $guardaFlags -and $avisoOk
    }
    Test-Check 'atalhos de trafego so valem onde o efeito e visivel' {
        # 'd' na tela de Regras ligava um filtro invisivel e ainda o mandava ao
        # servidor; '1'-'6' escreviam no store sem trocar a aba, dessincronizando
        # cliente e servidor; 'f' mirava sempre o filtro do Trafego, entao em
        # Logs -- que tem tres filtros proprios -- nao fazia nada.
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        $html = Join-Path (Split-Path -Parent $main) 'dashboard/public/index.html'
        if (-not (Test-Path -LiteralPath $js) -or -not (Test-Path -LiteralPath $html)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        $markup = Get-Content -LiteralPath $html -Raw
        $escopo = ($src -match "const emTrafego = this\.view === 'traffic'") -and
                  ($src -match 'if \(!veTrafego &&') -and ($src -match 'if \(!emTrafego &&')
        # store -> componente, sem rastrear this.mode no mesmo efeito. Rastrear
        # os dois lados fazia o clique voltar imediatamente para Fluxos.
        $sincro = $src -match "const m = Alpine\.store\('traffic'\)\.mode;(?s:.*?)queueMicrotask\(\(\) => \{\s*\r?\n\s*if \(m && m !== this\.mode\)"
        $clique = $src -match "setMode\(m\)\s*\{\s*(?s:.*?)Alpine\.store\('traffic'\)\.mode = m;\s*\r?\n\s*this\.mode = m;"
        # Os dois resumos da Visão geral permanecem em Fluxos; só a tela de
        # Tráfego acompanha a aba compartilhada.
        $resumosIsolados = ([regex]::Matches($markup, 'wufwTrafficPanel\(\{ syncMode: false \}\)')).Count -eq 2 -and
                           $src -match 'const syncMode = options\.syncMode !== false'
        $appsProtegido = $src -match "nextMode === 'apps' && Alpine\.store\('ws'\)\.source !== 'etw'" -and
                          $markup -match 'Apps quando a fonte é ETW'
        # 'f' procura dentro do painel ATIVO e so foca o que esta visivel.
        $foco = ($src -match "querySelector\('#panel-' \+ this\.view\)") -and
                ($src -match 'el\.offsetParent !== null')
        # Rodape contextual em vez da lista fixa.
        $rodape = $src -match 'atalhosDaSecao\(\)'
        # KPIs da Visão geral são destinos determinísticos. Alternar o filtro
        # fazia "Permitidos" mostrar todos quando o estado já estava ativo.
        $kpis = $markup -match '\$store\.traffic\.allowsOnly = true; \$store\.traffic\.dropsOnly = false; sendView\(\); setView\(''traffic''\)' -and
                $markup -match '\$store\.traffic\.dropsOnly = true; \$store\.traffic\.allowsOnly = false; sendView\(\); setView\(''traffic''\)'
        $escopo -and $sincro -and $clique -and $resumosIsolados -and $appsProtegido -and $foco -and $rodape -and $kpis
    }
    Test-Check 'aba Apps segue a fonte real, nao um valor fixo' {
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        if (-not (Test-Path -LiteralPath $js)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        # Antes: get etwActive() { return false; }
        ($src -match "etwActive\(\)\s*\{\s*return Alpine\.store\('ws'\)\.source === 'etw'") -and
        ($src -notmatch 'ETW not available from WS by default') -and
        ($src -match 'function nomeDoPrograma\(') -and
        # O agregador usa Key; procurar apenas app/name deixava a coluna vazia.
        ($src -match "case 'apps': return row\.key \|\| row\.app \|\| row\.name") -and
        # Ação em linha agregada detalha a dimensão; não abre drawer de fluxo
        # com destino/porta vazios e conclusões falsas sobre regra/processo.
        ($src -match "if \(this\.mode !== 'flows'\)\s*\{\s*this\.drillDown\(row\)") -and
        ($src -match "case 'apps': \{(?s:.*?)filtro = 'app '")
    }
    Test-Check 'filtros visuais completos chegam cumulativamente ao backend' {
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $js) -or -not (Test-Path -LiteralPath $srv)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        $server = Get-Content -LiteralPath $srv -Raw
        # Origem/destino/porta/protocolo sem action antes só filtravam a tabela
        # já recebida; o servidor continuava agregando o log inteiro. O texto e
        # os chips também se anulavam, embora a UI exibisse ambos.
        $cliente = ($src -match "if \(t\.filterInput && t\.filterInput\.trim\(\)\) parts\.push") -and
                   ($src -match "if \(gf\.port\) parts\.push\('port', gf\.port\)") -and
                   ($src -match "if \(gf\.from\) parts\.push\('from', gf\.from\)") -and
                   ($src -match "if \(gf\.to\) parts\.push\('to', gf\.to\)")
        # O filtro de aplicação só é válido com a fonte ETW, propriedade da
        # captura que precisa acompanhar cada conexão.
        $servidor = ($server -match 'Source\s+=\s+"\$\(\$Shared\.Source\)"') -and
                    ($server -match "contains '--app'(?s:.*?)tokens\.Add\('--source'\)")
        $cliente -and $servidor
    }
    Test-Check 'reconexão WebSocket restaura preferências da visão' {
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        if (-not (Test-Path -LiteralPath $js)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        $open = [regex]::Match(
            $src,
            'wsSocket\.onopen\s*=\s*\(\)\s*=>\s*\{(?<body>[\s\S]*?)\r?\n\s*\};'
        )
        $open.Success -and
        $open.Groups['body'].Value -match 'subscribe' -and
        $open.Groups['body'].Value -match 'sendViewState\(\)'
    }
    Test-Check 'commit desativa geração antiga e precede tarefas dependentes do estado' {
        $src = Get-Content -LiteralPath $main -Raw -Encoding UTF8
        $sync = [regex]::Match(
            $src,
            'function Sync-WufwFirewall\s*\{(?<body>[\s\S]*?)\r?\n\}\r?\n\r?\nfunction Set-WufwDefaultPolicies'
        )
        if (-not $sync.Success) { return $false }
        $body = $sync.Groups['body'].Value
        $disable = $body.IndexOf('Set-NetFirewallRule -Name $oldRule.Name')
        $commit = $body.IndexOf('Set-WufwState $State')
        $watcher = $body.IndexOf('Update-WufwLimitWatcher $State')
        $temporary = $body.IndexOf('Update-WufwTemporaryRuleTask $State')
        $disable -ge 0 -and $commit -gt $disable -and
        $watcher -gt $commit -and $temporary -gt $commit -and
        $body -notmatch 'if \(-not \$State\.enabled -and \$previousRuleStates\.Count'
    }
    Test-Check 'consultor informa fallback e tolera provedor lento' {
        $adv = Join-Path (Split-Path -Parent $main) 'dashboard/advisor.ps1'
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        $html = Join-Path (Split-Path -Parent $main) 'dashboard/public/index.html'
        if (@(@($adv,$srv,$js,$html) | Where-Object { -not (Test-Path -LiteralPath $_) }).Count) { return $false }
        $advisor = Get-Content -LiteralPath $adv -Raw
        $server = Get-Content -LiteralPath $srv -Raw
        $client = Get-Content -LiteralPath $js -Raw
        $markup = Get-Content -LiteralPath $html -Raw
        ($advisor -match 'TimeoutSeconds = 30') -and
        ($advisor -match 'Min\(30, \$TimeoutSeconds\)') -and
        ($advisor -match "fallbackReason") -and
        ($advisor -match "tempo limite de 30s excedido") -and
        ($advisor -match 'enable_thinking.+\$true') -and
        ($advisor -match "thinking_budget.+256") -and
        ($advisor -match 'function Test-WufwAdvisorScope') -and
        ($advisor -match 'Get-WufwAdvisorOpenAiTools') -and
        ($advisor -match 'orçamento total de 50s excedido') -and
        ($advisor -match 'ESCOPO OBRIGATORIO') -and
        ($server -match 'function New-WufwAdvisorResponseData') -and
        ($server -match 'fallbackReason\s*=\s*\$\(if \(\$Result\.fallbackReason\)') -and
        ($server -match 'contextTools\s*=\s*@\(\$Result\.contextTools') -and
        ($client -match 'fallbackReason: .*fallbackReason') -and
        ($client -match 'contextTools: Array\.isArray') -and
        ($markup -match 'análise offline.*fallbackReason') -and
        ($markup -match "source === 'scope'.*fora do escopo") -and
        ($markup -match 'Array\.isArray\(msg\.contextTools\) \? \(''Dados consultados:')
    }
    Test-Check 'consultor do dashboard não executa no loop HTTP ou WS' {
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $srv)) { return $false }
        $server = Get-Content -LiteralPath $srv -Raw
        ($server -match 'function Start-WufwAdvisorJob') -and
        ($server -match 'RedirectStandardInput\s*=\s*\$true') -and
        ($server -match 'function Complete-WufwAdvisorJobs') -and
        ($server -match 'Complete-WufwAdvisorJobs -Shared \$shared') -and
        ($server -match '\$responseDeferred\s*=\s*\$true') -and
        ($server -notmatch 'Invoke-WufwAdvisor\s+-Message')
    }
    Test-Check 'worker do consultor usa JSON limpo e funciona offline' {
        $request = [ordered]@{
            message='Qual o status do firewall?'
            offline=$true
            shared=[ordered]@{
                source='file';sourceReason='teste';etwFlags=$null;elevated=$false
                logAccessible=$false;historyPaused=$false;blindSpots=@()
                alerts=@();beacons=@();entries=@()
            }
        } | ConvertTo-Json -Depth 8 -Compress
        $raw = @($request | & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass `
            -File $main internal advisor-worker 2>&1)
        $exit = $LASTEXITCODE
        $obj = "$($raw[0])" | ConvertFrom-Json -Depth 20
        $exit -eq 0 -and $raw.Count -eq 1 -and $obj.ok -and
        "$($obj.result.source)" -eq 'expert' -and "$($obj.result.text)".Length -gt 0
    }
    Test-Check 'superfície REST órfã foi removida e API restante está documentada' {
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        $reference = Join-Path (Split-Path -Parent $main) 'REFERENCE.md'
        if (-not (Test-Path -LiteralPath $srv) -or -not (Test-Path -LiteralPath $reference)) { return $false }
        $server = Get-Content -LiteralPath $srv -Raw
        $docs = Get-Content -LiteralPath $reference -Raw
        $removed = @('/api/view','/api/doctor','/api/status','/api/alerts')
        $documentedMissing = @(
            '/api/rules','/api/audit','/api/exposure','/api/resolve','/api/logs',
            '/api/history','/api/posture','/api/advisor/config','/api/advisor/chat'
        ) | Where-Object { -not $docs.Contains("$_") }
        -not @($removed | Where-Object { $server.Contains($_) }).Count -and
        @($documentedMissing).Count -eq 0
    }
    Test-Check 'proteção de origem cobre também GETs da API' {
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $srv)) { return $false }
        $server = Get-Content -LiteralPath $srv -Raw
        ($server -match 'if \(-not \(Test-WufwDashboardRequestOrigin \$request\)\)') -and
        ($server -notmatch '\$method -notin @\(''GET'', ''HEAD''\)') -and
        ($server -match "Sec-Fetch-Site") -and ($server -match "'same-origin', 'none'")
    }
    Test-Check 'consultor renderiza Markdown estruturado sem inserir HTML bruto' {
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        $css = Join-Path (Split-Path -Parent $main) 'dashboard/public/style.css'
        if (-not (Test-Path -LiteralPath $js) -or -not (Test-Path -LiteralPath $css)) { return $false }
        $client = Get-Content -LiteralPath $js -Raw
        $style = Get-Content -LiteralPath $css -Raw
        ($client -match 'const inline = value =>') -and
        ($client -match 'let s = esc\(value\)') -and
        ($client -match 'tableDivider') -and
        ($client -match '<pre><code>') -and
        ($client -match 'data-table data-table-compact') -and
        ($style -match '\.chat-content pre') -and
        ($style -match '\.chat-content blockquote')
    }
    Test-Check 'rotulo de fluxo coloca IPv6 entre colchetes' {
        # "2001:4860:4860::8888:443" é um endereço IPv6 válido por si só: colado
        # sem colchetes não dá para saber onde termina o host e começa a porta.
        # Mesmo caso de "::1:8420". RFC 5952 §6.
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        if (-not (Test-Path -LiteralPath $js)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        # A composição host:porta do rótulo de fluxo passa pelo helper.
        ($src -match 'function hostPorta\(') -and
        ($src -match "hostPorta\(row\.dst, row\.port\)") -and
        ($src -match "includes\(':'\).*\[.*\+ h \+.*\]")
    }
    Test-Check 'botao Copiar limite extrai a porta do alerta' {
        # O regex estava sem barras invertidas (/portas+(d+)/): nunca casava e o
        # botão rotulado "Copiar limite" copiava o 'deny' do fallback, bloqueando
        # a origem inteira em vez de limitar a taxa na porta anunciada.
        $js = Join-Path (Split-Path -Parent $main) 'dashboard/public/app.js'
        if (-not (Test-Path -LiteralPath $js)) { return $false }
        $src = Get-Content -LiteralPath $js -Raw
        if ($src -notmatch [regex]::Escape('/porta\s+(\d+)/')) { return $false }
        # E o regex corrigido casa mesmo com o texto real do alerta.
        $texto = "198.51.100.23 insiste na porta 3389 (72 bloqueios TCP - considere 'wufw limit')"
        ($texto -match 'porta\s+(\d+)') -and $Matches[1] -eq '3389'
    }
    Test-Check 'endpoints de array serializam com -InputObject' {
        # '$x | ConvertTo-Json' desenrola o array: 0 itens viram corpo VAZIO
        # (Content-Length: 0 com content-type JSON, quebrando res.json() no
        # frontend) e 1 item vira objeto solto em vez de array. Atingia
        # /api/logs (sempre, sem elevação) e /api/rules (com 0 ou 1 regra).
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $srv)) { return $false }
        $src = Get-Content -LiteralPath $srv -Raw
        $semantica = (ConvertTo-Json -InputObject @() -Compress) -eq '[]' -and
                     (ConvertTo-Json -InputObject @(@{a=1}) -Compress) -eq '[{"a":1}]'
        $logsOk  = $src -match '\$response \(ConvertTo-Json -InputObject @\(\$logData\)'
        $rulesOk = $src -match '\$response \(ConvertTo-Json -InputObject @\(\$rules\)'
        $semantica -and $logsOk -and $rulesOk
    }
    Test-Check 'Read-WufwDashboardLogTail captura log inacessivel' {
        # Test-Path/Get-Item sobre o pfirewall.log emitem erro NÃO terminante
        # sem elevação: o 'catch {}' do handler não disparava e o registro cru
        # ia para o console a cada GET /api/logs.
        $srv = Join-Path (Split-Path -Parent $main) 'dashboard/server.ps1'
        if (-not (Test-Path -LiteralPath $srv)) { return $false }
        $src = Get-Content -LiteralPath $srv -Raw
        $corpo = ($src -split 'function Read-WufwDashboardLogTail')[1]
        $corpo = ($corpo -split "`nfunction ")[0]
        ($corpo -match "ErrorActionPreference = 'Stop'") -and ($corpo -match 'catch \{ return @\(\) \}')
    }
    Test-Check 'desinstalador recusa diretório arbitrário mesmo com Force' {
        $target = Join-Path $testData 'nao-e-wufw'
        [IO.Directory]::CreateDirectory($target) | Out-Null
        [IO.File]::WriteAllText((Join-Path $target 'important.txt'),'preservar')
        $out = & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'uninstall.ps1') `
            -WhatIf -Force -InstallDir $target 2>&1 | Out-String
        $LASTEXITCODE -ne 0 -and $out -match 'remoção recusada' -and
        (Test-Path -LiteralPath (Join-Path $target 'important.txt'))
    }
}
finally {
    $env:ProgramData = $oldProgramData
    if (Test-Path -LiteralPath $testData) {
        $full = [IO.Path]::GetFullPath($testData)
        $temp = [IO.Path]::GetFullPath($env:TEMP)
        if (-not $full.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase)) { throw 'limpeza de teste recusada.' }
        Remove-Item -LiteralPath $full -Recurse -Force
    }
}

Write-Host "`nResultado externo: $pass ok, $fail falha(s)"
if ($fail -gt 0) { exit 1 }
exit 0
