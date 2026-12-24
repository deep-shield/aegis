@echo off
cd /d "%~dp0"
title Aegis Browser

where python >nul 2>&1
if errorlevel 1 (
    echo Python not found. Install Python from https://www.python.org/
    pause
    exit /b 1
)

python -c "import PyQt6, PyQt6.QtWebEngineWidgets, PyQt6.QtWebEngineCore" >nul 2>&1
if errorlevel 1 (
    echo PyQt6 not found. Installing...
    python -m pip install PyQt6 PyQt6-WebEngine
)

pythonw main.py
