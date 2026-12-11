@echo off
REM Local launcher: starts cloud service + client service, opens browser.
REM This file is intentionally ASCII-only: cmd.exe reads .bat in the ANSI
REM codepage, so non-ASCII bytes here would be garbled on some systems.
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Searchable Encryption - Local Database App
echo   data: runtime\webapp\cloud.db  +  client.db
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 goto nopython

python -X utf8 webapp\server.py %*
echo.
echo Service stopped. Your data stays in runtime\webapp\.
pause
exit /b 0

:nopython
echo [ERROR] Python not found in PATH.
echo Install Python 3.8 or newer and check "Add Python to PATH".
pause
exit /b 1
