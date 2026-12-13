@echo off
REM Cybershield IDS - Windows Startup Script
REM Runs both FastAPI backend and Vite frontend

echo ============================================================
echo Cybershield IDS - Starting Services
echo ============================================================

set PROJECT_ROOT=%~dp0
set BACKEND_DIR=%PROJECT_ROOT%backend
set FRONTEND_DIR=%PROJECT_ROOT%frontend

REM Check if backend venv exists
if not exist "%BACKEND_DIR%\venv" (
    echo Creating Python virtual environment...
    python -m venv "%BACKEND_DIR%\venv"
    echo Installing backend dependencies...
    "%BACKEND_DIR%\venv\Scripts\pip.exe" install -r "%BACKEND_DIR%\requirements.txt"
)

REM Check if frontend node_modules exists
if not exist "%FRONTEND_DIR%\node_modules" (
    echo Installing frontend dependencies...
    cd /d "%FRONTEND_DIR%"
    npm install
    cd /d "%PROJECT_ROOT%"
)

echo.
echo Starting services...
echo.

REM Start backend in new window
start "Cybershield IDS Backend" cmd /k "
    cd /d "%BACKEND_DIR%"
    call venv\Scripts\activate
    python -m app.main
"

REM Wait for backend to start
timeout /t 3 /nobreak >nul

REM Start frontend in new window
start "Cybershield IDS Frontend" cmd /k "
    cd /d "%FRONTEND_DIR%"
    npm run dev
"

echo ============================================================
echo Services started!
echo.
echo Backend:  http://localhost:8000
echo Frontend: http://localhost:3000
echo API Docs: http://localhost:8000/docs
echo ============================================================
echo.
echo Close the terminal windows to stop the services.
pause
