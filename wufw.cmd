@echo off
setlocal
where pwsh.exe >nul 2>nul
if errorlevel 1 (
  echo ERRO: PowerShell 7.2 ou superior ^(pwsh.exe^) e obrigatorio. 1>&2
  exit /b 9009
)
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0wufw.ps1" %*
exit /b %ERRORLEVEL%
