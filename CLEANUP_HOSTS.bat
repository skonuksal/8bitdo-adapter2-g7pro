@echo off
setlocal
title 8BitDo Adapter 2 - Cleanup Hosts

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
python "%~dp0g7pro_adapter2_patcher.py" --cleanup
echo.
pause
