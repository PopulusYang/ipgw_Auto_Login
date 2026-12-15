@echo off
setlocal
set "CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo csc.exe not found: %CSC%
  exit /b 1
)
"%CSC%" -nologo -optimize+ -target:exe -platform:anycpu -out:"%~dp0IpgwAutoLogin.exe" ^
  -r:System.dll -r:System.Core.dll -r:System.Web.Extensions.dll -r:System.ServiceProcess.dll ^
  "%~dp0src\*.cs"
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)
echo BUILD OK: %~dp0IpgwAutoLogin.exe
