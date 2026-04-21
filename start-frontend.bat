@echo off
echo Starting PhishGuard Frontend Server...
echo.

REM Check if Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python from https://python.org
    pause
    exit /b 1
)

REM Check if we're in the correct directory
if not exist "index.html" (
    echo ERROR: index.html not found in current directory
    echo Please navigate to the frontend directory first
    pause
    exit /b 1
)

echo Starting local server on http://localhost:3000
echo Press Ctrl+C to stop the server
echo.

REM Start the Python HTTP server
python -m http.server 3000

pause
