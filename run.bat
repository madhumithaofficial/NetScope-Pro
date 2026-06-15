@echo off
title NetScope Pro
cd /d "%~dp0"

echo ============================================
echo   NetScope Pro - Network Packet Analyzer
echo ============================================
echo.

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Python is not installed or not in PATH.
    pause
    exit /b 1
)

if not exist "venv\Scripts\activate.bat" (
    echo Creating virtual environment...
    python -m venv venv
    call venv\Scripts\activate.bat
    echo Installing dependencies...
    pip install -r requirements.txt
) else (
    call venv\Scripts\activate.bat
)

echo Starting NetScope Pro...
echo NOTE: Run this script as Administrator for packet capture.
echo.
python main.py

if %errorlevel% neq 0 pause
