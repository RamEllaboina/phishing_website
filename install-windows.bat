@echo off
echo ========================================
echo PhishGuard Windows Installation Script
echo ========================================
echo.

echo [1/6] Checking Python...
python --version
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.8+ from https://python.org
    pause
    exit /b 1
)

echo.
echo [2/6] Installing basic dependencies...
python -m pip install --upgrade pip
python -m pip install pandas numpy scipy liac-arff
python -m pip install fastapi uvicorn pydantic requests python-multipart
python -m pip install joblib cachetools loguru

echo.
echo [3/6] Installing scikit-learn (this may take a while)...
python -m pip install scikit-learn==1.3.0

echo.
echo [4/6] Installing visualization libraries...
python -m pip install matplotlib seaborn

echo.
echo [5/6] Installing optional dependencies...
python -m pip install tldextract python-whois shap

echo.
echo [6/6] Training models...
cd ml_model
python train.py

if errorlevel 1 (
    echo ERROR: Model training failed
    echo Check if the dataset is in the correct location
    pause
    exit /b 1
)

echo.
echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo Next steps:
echo 1. Start the API server: cd backend && python app.py
echo 2. Open frontend: Open frontend/index.html in browser
echo 3. Install Chrome extension from extension/ folder
echo.
pause
