#requires -Version 7.2
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'wufw'),
    [switch]$NoPath,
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
        throw 'Execute o instalador em um terminal PowerShell 7 elevado (Executar como Administrador).'
    }
}

function Test-PathEntry {
    param([string]$PathValue, [string]$Candidate)
    foreach ($entry in @($PathValue -split ';')) {
        if ($entry.TrimEnd('\') -ieq $Candidate.TrimEnd('\')) { return $true }
    }
    return $false
}

function Protect-StateRoot {
    param([string]$Path)
    [void](New-Item -ItemType Directory -Path $Path -Force)
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($entry in @(
        @('S-1-5-18', [Security.AccessControl.FileSystemRights]::FullControl),
        @('S-1-5-32-544', [Security.AccessControl.FileSystemRights]::FullControl),
        @('S-1-5-32-545', [Security.AccessControl.FileSystemRights]::ReadAndExecute)
    )) {
        $sid = [Security.Principal.SecurityIdentifier]::new($entry[0])
        [void]$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $entry[1], $inherit, $propagation, $allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

if (-not $WhatIfPreference) { Assert-Administrator }
if ($PSVersionTable.PSVersion -lt [version]'7.2') { throw 'PowerShell 7.2 ou superior é obrigatório.' }

$sourceDir = Split-Path -Parent $PSCommandPath
$sourceScript = Join-Path $sourceDir 'wufw.ps1'
$sourceCmd = Join-Path $sourceDir 'wufw.cmd'
$sourceUninstallScript = Join-Path $sourceDir 'uninstall.ps1'
$sourceUninstallCmd = Join-Path $sourceDir 'uninstall.cmd'
if (@(@($sourceScript, $sourceCmd, $sourceUninstallScript, $sourceUninstallCmd) | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -gt 0) {
    throw 'wufw.ps1, wufw.cmd, uninstall.ps1 e uninstall.cmd precisam estar ao lado de install.ps1.'
}

$tokens = $null; $errors = $null
[Management.Automation.Language.Parser]::ParseFile($sourceScript, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) { throw "wufw.ps1 contém erro de sintaxe: $($errors[0].Message)" }
$versionText = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $sourceScript --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch '^wufw\s+(\d+\.\d+\.\d+)$') {
    throw "não foi possível determinar a versão pública do wufw: '$versionText'."
}
$productVersion = $Matches[1]

$resolvedParent = [IO.Path]::GetFullPath((Split-Path -Parent $InstallDir))
$resolvedInstall = [IO.Path]::GetFullPath($InstallDir)
if (-not $resolvedInstall.StartsWith($resolvedParent, [StringComparison]::OrdinalIgnoreCase)) { throw 'diretório de instalação inválido.' }

if (-not $Force -and (Test-Path -LiteralPath $resolvedInstall)) {
    $answer = Read-Host "A instalação em '$resolvedInstall' será atualizada. Continuar? (s/N)"
    if ($answer -notmatch '^[sSyY]$') {
        Write-SetupMessage 'Instalação cancelada. Nenhum arquivo foi alterado.' 'Yellow'
        exit 2
    }
}

if ($PSCmdlet.ShouldProcess($resolvedInstall, 'Instalar wufw')) {
    $installExisted = Test-Path -LiteralPath $resolvedInstall
    [void](New-Item -ItemType Directory -Path $resolvedInstall -Force)
    $staging = Join-Path $resolvedInstall ('.staging-' + [guid]::NewGuid().ToString('N'))
    $backup = Join-Path $resolvedInstall ('.backup-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $staging -Force)
    [void](New-Item -ItemType Directory -Path $backup -Force)
    $machinePathBefore = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $pathAdded = $false
    $committing = $false
    $previousPathOwned = $false
    $oldManifestPath = Join-Path $resolvedInstall 'install-manifest.json'
    if (Test-Path -LiteralPath $oldManifestPath) {
        try { $previousPathOwned = [bool]((Get-Content -LiteralPath $oldManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json).pathAdded) }
        catch { $previousPathOwned = $false }
    }
    try {
        Protect-StateRoot (Join-Path $env:ProgramData 'wufw')
        Copy-Item -LiteralPath $sourceScript -Destination (Join-Path $staging 'wufw.ps1') -Force
        Copy-Item -LiteralPath $sourceCmd -Destination (Join-Path $staging 'wufw.cmd') -Force
        Copy-Item -LiteralPath $sourceUninstallScript -Destination (Join-Path $staging 'uninstall.ps1') -Force
        Copy-Item -LiteralPath $sourceUninstallCmd -Destination (Join-Path $staging 'uninstall.cmd') -Force

        $sourceDashboard = Join-Path $sourceDir 'dashboard'
        if (-not (Test-Path -LiteralPath $sourceDashboard)) {
            throw "diretório 'dashboard' não encontrado ao lado de install.ps1."
        }
        $requiredVendor = @('echarts.min.js', 'alpine.min.js')
        foreach ($v in $requiredVendor) {
            if (-not (Test-Path -LiteralPath (Join-Path $sourceDashboard "public\vendor\$v"))) {
                throw "arquivo vendor obrigatório ausente: dashboard\public\vendor\$v"
            }
        }
        $requiredPublic = @('index.html', 'app.js', 'style.css')
        foreach ($f in $requiredPublic) {
            if (-not (Test-Path -LiteralPath (Join-Path $sourceDashboard "public\$f"))) {
                throw "arquivo público obrigatório ausente: dashboard\public\$f"
            }
        }
        Copy-Item -LiteralPath $sourceDashboard -Destination (Join-Path $staging 'dashboard') -Recurse -Force

        $testData = Join-Path $env:TEMP ('wufw-install-test-' + [guid]::NewGuid().ToString('N'))
        $oldProgramData = $env:ProgramData
        try {
            $env:ProgramData = $testData
            Write-SetupMessage 'Validando o pacote em ambiente temporário...' 'Cyan'
            $selfTestOutput = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $staging 'wufw.ps1') self-test 2>&1 | Out-String).Trim()
            $selfTestExitCode = $LASTEXITCODE
            if ($selfTestExitCode -ne 0) {
                throw "self-test falhou com código $selfTestExitCode.`n$selfTestOutput"
            }
            Write-SetupMessage 'Validação interna: aprovada.' 'Green'
        }
        finally {
            $env:ProgramData = $oldProgramData
            if (Test-Path -LiteralPath $testData) { Remove-Item -LiteralPath $testData -Recurse -Force }
        }

        foreach ($name in @('wufw.ps1', 'wufw.cmd', 'uninstall.ps1', 'uninstall.cmd', 'install-manifest.json')) {
            $old = Join-Path $resolvedInstall $name
            if (Test-Path -LiteralPath $old) { Copy-Item -LiteralPath $old -Destination (Join-Path $backup $name) -Force }
        }
        $oldDashboard = Join-Path $resolvedInstall 'dashboard'
        if (Test-Path -LiteralPath $oldDashboard) {
            Copy-Item -LiteralPath $oldDashboard -Destination (Join-Path $backup 'dashboard') -Recurse -Force
        }
        $committing = $true
        Move-Item -LiteralPath (Join-Path $staging 'wufw.ps1') -Destination (Join-Path $resolvedInstall 'wufw.ps1') -Force
        Move-Item -LiteralPath (Join-Path $staging 'wufw.cmd') -Destination (Join-Path $resolvedInstall 'wufw.cmd') -Force
        Move-Item -LiteralPath (Join-Path $staging 'uninstall.ps1') -Destination (Join-Path $resolvedInstall 'uninstall.ps1') -Force
        Move-Item -LiteralPath (Join-Path $staging 'uninstall.cmd') -Destination (Join-Path $resolvedInstall 'uninstall.cmd') -Force

        if (Test-Path -LiteralPath (Join-Path $resolvedInstall 'dashboard')) {
            Remove-Item -LiteralPath (Join-Path $resolvedInstall 'dashboard') -Recurse -Force
        }
        Move-Item -LiteralPath (Join-Path $staging 'dashboard') -Destination (Join-Path $resolvedInstall 'dashboard') -Force

        if (-not $NoPath -and -not (Test-PathEntry $machinePathBefore $resolvedInstall)) {
            $newPath = (($machinePathBefore.TrimEnd(';') + ';' + $resolvedInstall).Trim(';'))
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'Machine')
            $pathAdded = $true
        }

        $manifest = [ordered]@{
            version = 1; productVersion = $productVersion; installedAt = (Get-Date).ToString('o')
            installDir = $resolvedInstall; pathAdded = ($pathAdded -or $previousPathOwned)
        }
        [IO.File]::WriteAllText((Join-Path $resolvedInstall 'install-manifest.json'),
            ($manifest | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
    }
    catch {
        if ($committing) {
            if ($pathAdded) { [Environment]::SetEnvironmentVariable('Path', $machinePathBefore, 'Machine') }
            foreach ($name in @('wufw.ps1', 'wufw.cmd', 'uninstall.ps1', 'uninstall.cmd', 'install-manifest.json')) {
                $target = Join-Path $resolvedInstall $name
                if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
                $saved = Join-Path $backup $name
                if (Test-Path -LiteralPath $saved) { Copy-Item -LiteralPath $saved -Destination $target -Force }
            }
            $savedDashboard = Join-Path $backup 'dashboard'
            if (Test-Path -LiteralPath $savedDashboard) {
                $targetDashboard = Join-Path $resolvedInstall 'dashboard'
                if (Test-Path -LiteralPath $targetDashboard) {
                    Remove-Item -LiteralPath $targetDashboard -Recurse -Force
                }
                Copy-Item -LiteralPath $savedDashboard -Destination $targetDashboard -Recurse -Force
            }
        }
        throw
    }
    finally {
        if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
        if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
        if (-not $installExisted -and (Test-Path -LiteralPath $resolvedInstall) -and @(Get-ChildItem -LiteralPath $resolvedInstall -Force).Count -eq 0) {
            Remove-Item -LiteralPath $resolvedInstall -Force
        }
    }

    Write-SetupMessage "wufw $productVersion instalado em $resolvedInstall" 'Green'
    Write-SetupMessage 'Nenhum perfil, regra ou política do firewall foi alterado.' 'Green'
    Write-SetupMessage 'Próximos passos:' 'Cyan'
    Write-SetupMessage '  1. Abra um novo terminal.'
    Write-SetupMessage '  2. Execute: wufw self-test'
    Write-SetupMessage '  3. Execute: wufw doctor'
    Write-SetupMessage '  4. Visualize primeiro: wufw --dry-run allow 443/tcp'
}
