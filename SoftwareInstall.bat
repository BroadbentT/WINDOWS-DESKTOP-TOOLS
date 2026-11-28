
@echo off
title Security Analysis Toolkit Downloader
color 0A

echo ==================================================
echo       SECURITY ANALYSIS TOOLKIT DOWNLOADER
echo ==================================================
echo.

:: Set download location
set "INSTALL_DIR=%USERPROFILE%\Downloads"

:: Check PowerShell script exists
if not exist "%INSTALL_DIR%\Download-Analysis-Toolkit.ps1" (
    echo [ERROR] PowerShell script not found!
    echo.
    echo Expected:
    echo %INSTALL_DIR%\Download-Analysis-Toolkit.ps1
    echo.
    pause
    exit /b 1
)

echo [1/3] Checking PowerShell...
where powershell.exe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Windows PowerShell not found.
    pause
    exit /b 1
)

echo [2/3] Starting toolkit download...
echo.
echo Destination: %USERPROFILE%\Security-Toolkit
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%INSTALL_DIR%\Download-Analysis-Toolkit.ps1"

if errorlevel 1 (
    echo.
    echo [WARNING] The download script reported an error.
) else (
    echo.
    echo [SUCCESS] Download process finished.
)

echo.
echo [3/3] Opening toolkit folder...
if exist "%USERPROFILE%\Security-Toolkit" (
    explorer.exe "%USERPROFILE%\Security-Toolkit"
)

echo.
echo ==================================================
echo                  PROCESS FINISHED
echo ==================================================
echo.
pause
