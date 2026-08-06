#requires -Version 7.2
<#
.SYNOPSIS
  Instala os hooks locais (.githooks/*) em .git/hooks. Idempotente.
.NOTES
  Rode uma vez após clonar: pwsh -File .\setup-hooks.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$gitDir = Join-Path $root '.git'
$hooksDir = Join-Path $gitDir 'hooks'
if (-not (Test-Path -LiteralPath $hooksDir)) {
    throw "este diretório não é um clone git: $gitDir ausente."
}

foreach ($name in @('commit-msg', 'pre-push')) {
    $src = Join-Path $root (Join-Path '.githooks' $name)
    $dst = Join-Path $hooksDir $name
    if (-not (Test-Path -LiteralPath $src)) { throw "hook ausente no repositório: $src" }
    # Preserva LF e UTF-8 sem BOM: hook sh com CRLF quebra no interpretador.
    $text = [IO.File]::ReadAllText($src) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($dst, $text, [Text.UTF8Encoding]::new($false))
    if (Get-Command chmod -ErrorAction SilentlyContinue) { chmod +x $dst 2>$null | Out-Null }
}

Write-Host 'Hooks instalados: commit-msg, pre-push.' -ForegroundColor Green
Write-Host 'commit-msg: valida Conventional Commits no título.' -ForegroundColor DarkGray
Write-Host 'pre-push:   bloqueia push direto na branch default (bypass: git push --no-verify).' -ForegroundColor DarkGray
