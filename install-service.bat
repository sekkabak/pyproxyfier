@echo off
setlocal
REM Usage: install-service.bat LINUX_LAN_IP
REM        install-service.bat remove

net session >nul 2>&1
if errorlevel 1 (
  echo Run this file as Administrator.
  exit /b 1
)

set "HERE=%~dp0"
if "%HERE:~-1%"=="\" set "HERE=%HERE:~0,-1%"

if /I "%~1"=="remove" (
  schtasks /Delete /TN "pyproxyfier" /F
  del /f "%HERE%\pyproxyfier-service.cmd" 2>nul
  echo Removed the pyproxyfier startup task.
  exit /b 0
)

if "%~1"=="" (
  echo Usage: install-service.bat LINUX_LAN_IP
  echo        install-service.bat remove
  exit /b 1
)

set "RUNNER=%HERE%\pyproxyfier-service.cmd"
> "%RUNNER%" echo @echo off
>> "%RUNNER%" echo cd /d "%HERE%"
>> "%RUNNER%" echo call "%HERE%\pyproxyfier.bat" run --server %~1 ^>^> "%HERE%\service.log" 2^>^&1

schtasks /Create /F /TN "pyproxyfier" /SC ONSTART /DELAY 0000:30 /RU SYSTEM /RL HIGHEST /TR "%RUNNER%"
if errorlevel 1 (
  echo Failed to create the startup task.
  exit /b 1
)

schtasks /Run /TN "pyproxyfier"
echo Log: %HERE%\service.log
echo Remove it with: install-service.bat remove
exit /b 0
