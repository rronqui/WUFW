@echo off
setlocal
where pwsh.exe >nul 2>nul
if errorlevel 1 (
  echo ERRO: instale PowerShell 7.2 ou superior antes do wufw. 1>&2
  exit /b 9009
)
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
exit /b %ERRORLEVEL%
