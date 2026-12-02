@echo off
setlocal
REM Registers pyproxyfier to start at boot, then starts it now.
REM Usage: install-service.bat LINUX_LAN_IP
REM        install-service.bat remove

net session >nul 2>&1
if errorlevel 1 (
  echo Run this file as Administrator.
  exit /b 1
)

if /I "%~1"=="remove" (
  schtasks /Delete /TN "pyproxyfier" /F
  if exist "%~dp0pyproxyfier-service.cmd" del /f "%~dp0pyproxyfier-service.cmd"
  echo Removed the pyproxyfier startup task.
  exit /b 0
)

if "%~1"=="" (
  echo Usage: install-service.bat LINUX_LAN_IP
  echo        install-service.bat remove
  exit /b 1
)

set "HERE=%~dp0"
set "IP=%~1"
set "RUNNER=%HERE%pyproxyfier-service.cmd"

if exist "%HERE%pyproxyfier.bat" (
  set "LAUNCH=call \"%HERE%pyproxyfier.bat\" run --server %IP%"
) else if exist "%HERE%.venv\Scripts\python.exe" (
  set "LAUNCH=\"%HERE%.venv\Scripts\python.exe\" -m pyproxyfier run --server %IP%"
) else (
  set "LAUNCH=python -m pyproxyfier run --server %IP%"
)

> "%RUNNER%" echo @echo off
>> "%RUNNER%" echo cd /d "%HERE%"
>> "%RUNNER%" echo %LAUNCH% ^>^> "%HERE%service.log" 2^>^&1

schtasks /Create /F /TN "pyproxyfier" /SC ONSTART /DELAY 0000:30 /RU SYSTEM /RL HIGHEST /TR "\"%RUNNER%\""
if errorlevel 1 (
  echo Failed to create the startup task.
  exit /b 1
)

schtasks /Run /TN "pyproxyfier"
echo pyproxyfier starts 30 seconds after boot, as SYSTEM.
echo Log: %HERE%service.log
echo Remove it with: install-service.bat remove
exit /b 0
