#requires -Version 7.2
<#
.SYNOPSIS
  Monta o zip de distribuição do WUFW (allowlist) + SHA256SUMS.
.NOTES
  Não assina Authenticode. Passe -SignThumbprint para assinar .ps1 se houver cert.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot 'dist'),
    [string]$SignThumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'

function Write-Pack {
    param([string]$Message, [string]$Color = 'Gray')
    Write-Host $Message -ForegroundColor $Color
}

$root = $PSScriptRoot
$wufw = Join-Path $root 'wufw.ps1'
if (-not (Test-Path -LiteralPath $wufw)) { throw "wufw.ps1 não encontrado em $root" }

$versionText = (& pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $wufw --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch '^wufw\s+(\d+\.\d+\.\d+)$') {
    throw "versão inválida: '$versionText'"
}
$version = $Matches[1]
Write-Pack "Empacotando wufw $version ..." 'Cyan'

if (-not $SkipTests) {
    Write-Pack 'self-test...' 'Cyan'
    & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $wufw self-test
    if ($LASTEXITCODE -ne 0) { throw "self-test falhou com código $LASTEXITCODE" }
    Write-Pack 'test.ps1...' 'Cyan'
    & pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'test.ps1')
    if ($LASTEXITCODE -ne 0) { throw "test.ps1 falhou com código $LASTEXITCODE" }
}

$stageName = "wufw-$version"
$stage = Join-Path $OutputDir $stageName
$zipPath = Join-Path $OutputDir "wufw-$version.zip"
$sumPath = Join-Path $OutputDir 'SHA256SUMS'

if (Test-Path -LiteralPath $OutputDir) {
    Get-ChildItem -LiteralPath $OutputDir -Force | Remove-Item -Recurse -Force
}
[void](New-Item -ItemType Directory -Path $stage -Force)

$files = @(
    'wufw.ps1', 'wufw.cmd',
    'install.ps1', 'install.cmd',
    'uninstall.ps1', 'uninstall.cmd',
    'LICENSE', 'README.md', 'REFERENCE.md', 'UX-REVIEW.md',
    'SECURITY.md', 'CONTRIBUTING.md', 'version.txt'
)
foreach ($name in $files) {
    $src = Join-Path $root $name
    if (-not (Test-Path -LiteralPath $src)) { throw "arquivo obrigatório ausente: $name" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $stage $name) -Force
}

$dashSrc = Join-Path $root 'dashboard'
if (-not (Test-Path -LiteralPath $dashSrc)) { throw 'dashboard/ ausente' }
foreach ($req in @(
    'public\index.html', 'public\app.js', 'public\style.css',
    'public\vendor\echarts.min.js', 'public\vendor\alpine.min.js',
    'server.ps1', 'advisor.ps1', 'context.ps1', 'mcp.ps1', 'history.ps1', 'notifications.ps1'
)) {
    if (-not (Test-Path -LiteralPath (Join-Path $dashSrc $req))) {
        throw "dashboard incompleto: $req"
    }
}
Copy-Item -LiteralPath $dashSrc -Destination (Join-Path $stage 'dashboard') -Recurse -Force

# Nunca embutir lixo de lab/editor no pacote
Get-ChildItem -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -in @('.git', '.claude', '.omp') -or $_.Name -like '*.zip' } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

if ($SignThumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $SignThumbprint } |
        Select-Object -First 1
    if (-not $cert) { throw "certificado de código não encontrado: $SignThumbprint" }
    $toSign = @(Get-ChildItem -LiteralPath $stage -Filter '*.ps1' -Recurse -File)
    foreach ($f in $toSign) {
        Write-Pack "Assinando $($f.FullName.Substring($stage.Length + 1)) ..." 'Yellow'
        $sig = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert `
            -TimestampServer $TimestampServer -HashAlgorithm SHA256
        if ($sig.Status -ne 'Valid') {
            throw "assinatura inválida em $($f.Name): $($sig.Status) $($sig.StatusMessage)"
        }
    }
}

if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
Compress-Archive -Path $stage -DestinationPath $zipPath -CompressionLevel Optimal

$hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$zipFile = Split-Path -Leaf $zipPath
$sums = "$hash  $zipFile`n"
[IO.File]::WriteAllText($sumPath, $sums, [Text.UTF8Encoding]::new($false))

Write-Pack "OK  $zipPath" 'Green'
Write-Pack "OK  $sumPath" 'Green'
Write-Pack "SHA256 $hash" 'Cyan'
Write-Pack "Stage  $stage" 'DarkGray'

[pscustomobject]@{
    Version = $version
    Zip     = $zipPath
    Sums    = $sumPath
    Stage   = $stage
    Sha256  = $hash
}
