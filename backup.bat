@echo off
REM Data snapshot / restore helper.
REM   backup.bat              -> take a snapshot now
REM   backup.bat --list       -> list snapshots
REM   backup.bat --restore X  -> restore from snapshot X (stop service first)
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 goto nopython

python -X utf8 webapp\backup.py %*
echo.
echo Snapshots live in: backups\
echo WARNING: a snapshot contains the master key and KEM private keys.
echo Keep it offline. Do not upload it to a public link.
pause
exit /b 0

:nopython
echo [ERROR] Python not found in PATH.
pause
exit /b 1
