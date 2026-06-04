@echo off
title PhishGuard

cd /d "%~dp0"

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found. Please install Python 3.9+ first.
    pause
    exit /b 1
)

python -c "import streamlit" >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Installing dependencies...
    python -m pip install -r requirements.txt
    if %errorlevel% neq 0 (
        echo [ERROR] Dependency installation failed.
        echo [HELP] Try: python -m pip install -r requirements.txt
        pause
        exit /b 1
    )
    echo [INFO] Dependencies installed.
)

echo.
echo ========================================
echo    PhishGuard Starting...
echo ========================================
echo.
echo Open http://localhost:8501 in your browser
echo Press Ctrl+C to stop
echo.

streamlit run src/streamlit_app.py --server.headless true
if %errorlevel% neq 0 (
    pause
)
