@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0GhostRootToolbox.ps1"
if errorlevel 1 (
  echo.
  echo [FAILED] See logs\ folder and send the newest log file.
  pause
)
endlocal
