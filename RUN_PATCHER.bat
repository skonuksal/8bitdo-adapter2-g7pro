@echo off
setlocal
title 8BitDo Adapter 2 - GameSir G7 Pro Patcher

:: Auto-elevate to Administrator (required for temporary hosts redirect)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

:: Check Python 3
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python 3 not found in PATH.
    echo Install Python 3 from https://www.python.org/downloads/ (check "Add Python to PATH").
    echo.
    pause
    exit /b 1
)

cd /d "%~dp0"
python "%~dp0g7pro_adapter2_patcher.py" %*
echo.
pause
