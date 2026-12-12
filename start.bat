@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PY="
if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
if defined PY goto run
py -3 -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
if not errorlevel 1 goto launcher
if exist "%USERPROFILE%\.workbuddy\binaries\python\versions\3.13.12\python.exe" set "PY=%USERPROFILE%\.workbuddy\binaries\python\versions\3.13.12\python.exe"
if defined PY goto run
python -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
if errorlevel 1 goto missing
set "PY=python"
:run
"%PY%" -X utf8 webapp\server.py %*
goto done
:launcher
py -3 -X utf8 webapp\server.py %*
goto done
:missing
echo Python 3.10 or newer is required.
pause
exit /b 1
:done
if errorlevel 1 pause
endlocal
