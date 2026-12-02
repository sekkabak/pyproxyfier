@echo off
setlocal
cd /d "%~dp0"

REM Always follow the Linux HTTP server. Local config\rules.yaml is not read.
set "SERVER=%~1"
if /I "%SERVER%"=="run" set "SERVER=%~3"
if "%SERVER%"=="" if exist "%~dp0server.txt" set /p SERVER=<"%~dp0server.txt"
if "%SERVER%"=="" (
  echo Put the Linux LAN address in server.txt, or run: pyproxyfier.bat 10.0.0.5
  exit /b 1
)

net session >nul 2>&1
if errorlevel 1 (
  echo Run this file as Administrator.
  exit /b 1
)

if exist "%~dp0python.exe" (
  set "PY=%~dp0python.exe"
) else if exist "%~dp0.venv\Scripts\python.exe" (
  set "PY=%~dp0.venv\Scripts\python.exe"
) else (
  set "PY=python"
)
"%PY%" -m pyproxyfier run --server %SERVER%
exit /b %ERRORLEVEL%
