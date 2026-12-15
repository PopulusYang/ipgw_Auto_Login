@echo off
setlocal
net session >nul 2>&1
if not errorlevel 1 goto :admin
echo Requesting administrator privileges...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b
:admin
"%~dp0IpgwAutoLogin.exe" --uninstall %*
echo.
pause
