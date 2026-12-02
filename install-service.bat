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
  del /f "%HERE%\pyproxyfier-service.cmd" "%HERE%\pyproxyfier-task.xml" 2>nul
  echo Removed the pyproxyfier startup task.
  exit /b 0
)

if "%~1"=="" (
  echo Usage: install-service.bat LINUX_LAN_IP
  echo        install-service.bat remove
  exit /b 1
)

set "RUNNER=%HERE%\pyproxyfier-service.cmd"
set "XML=%HERE%\pyproxyfier-task.xml"
> "%RUNNER%" echo @echo off
>> "%RUNNER%" echo cd /d "%HERE%"
>> "%RUNNER%" echo set PYTHONUNBUFFERED=1
>> "%RUNNER%" echo call "%HERE%\pyproxyfier.bat" run --server %~1 2^>^&1 ^| powershell -NoProfile -Command "$p='%HERE%\service.log'; $m=5MB; $input | ForEach-Object { if ((Test-Path $p) -and (Get-Item $p).Length -ge $m) { $_ | Set-Content $p } else { $_ | Add-Content $p } }"

> "%XML%" echo ^<?xml version="1.0"?^>
>> "%XML%" echo ^<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"^>
>> "%XML%" echo ^<Triggers^>^<BootTrigger^>^<Enabled^>true^</Enabled^>^<Delay^>PT30S^</Delay^>^</BootTrigger^>^</Triggers^>
>> "%XML%" echo ^<Principals^>^<Principal^>^<UserId^>S-1-5-18^</UserId^>^<RunLevel^>HighestAvailable^</RunLevel^>^</Principal^>^</Principals^>
>> "%XML%" echo ^<Settings^>^<MultipleInstancesPolicy^>IgnoreNew^</MultipleInstancesPolicy^>^<DisallowStartIfOnBatteries^>false^</DisallowStartIfOnBatteries^>^<StopIfGoingOnBatteries^>false^</StopIfGoingOnBatteries^>^<ExecutionTimeLimit^>PT0S^</ExecutionTimeLimit^>^</Settings^>
>> "%XML%" echo ^<Actions^>^<Exec^>^<Command^>%RUNNER%^</Command^>^<WorkingDirectory^>%HERE%^</WorkingDirectory^>^</Exec^>^</Actions^>
>> "%XML%" echo ^</Task^>

schtasks /Create /F /TN "pyproxyfier" /XML "%XML%"
if errorlevel 1 (
  echo Failed to create the startup task.
  exit /b 1
)

schtasks /Run /TN "pyproxyfier"
echo Log: %HERE%\service.log
echo Remove it with: install-service.bat remove
exit /b 0
