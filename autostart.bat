@echo off
REM Enable / disable auto-start on login by installing a copy of start.bat
REM into the user's Startup folder. No registry, no admin rights.
setlocal
set "STARTUP=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
set "TARGET=%STARTUP%\se-local-start.bat"

if /I "%~1"=="off" goto off

copy /Y "%~dp0start.bat" "%TARGET%" >nul
if errorlevel 1 goto fail
echo [OK] Autostart enabled.
echo      %TARGET%
echo      The service will start when you log in, with a console window.
pause
exit /b 0

:off
if exist "%TARGET%" del /f /q "%TARGET%"
if exist "%TARGET%" goto fail
echo [OK] Autostart disabled.
pause
exit /b 0

:fail
echo [ERROR] Could not update the Startup folder.
echo Path: %TARGET%
pause
exit /b 1
