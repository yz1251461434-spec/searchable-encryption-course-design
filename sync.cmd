@echo off
REM Windows launcher for sync.py (auto commit + push watcher).
REM Keep this file ASCII-only: cmd.exe garbles non-ANSI bytes.
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python not found in PATH.
    pause
    exit /b 1
)
echo Starting auto-sync watcher. Close this window or press Ctrl+C to stop.
python sync.py %*
pause
