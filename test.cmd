@echo off
setlocal
where pwsh.exe >nul 2>nul || exit /b 9009
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0test.ps1" %*
exit /b %ERRORLEVEL%
