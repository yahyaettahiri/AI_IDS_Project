#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Start AI IDS Dashboard - FastAPI backend + React frontend

.DESCRIPTION
    Launches both the FastAPI backend server and Vite frontend dev server
    in separate PowerShell windows for easy monitoring.
#>

param(
    [switch]$InstallDeps
)

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
$BackendDir = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "AI IDS Dashboard - Starting Services" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Backend setup
$VenvDir = Join-Path $BackendDir "venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython) -or $InstallDeps) {
    Write-Host "`nSetting up Python virtual environment..." -ForegroundColor Yellow
    if (Test-Path $VenvDir) { Remove-Item $VenvDir -Recurse -Force }
    python -m venv $VenvDir
    Write-Host "Installing backend dependencies..." -ForegroundColor Yellow
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install -r (Join-Path $BackendDir "requirements.txt")
}

# Frontend setup
$NodeModules = Join-Path $FrontendDir "node_modules"
if (-not (Test-Path $NodeModules) -or $InstallDeps) {
    Write-Host "`nInstalling frontend dependencies..." -ForegroundColor Yellow
    Set-Location $FrontendDir
    npm install
    Set-Location $ProjectRoot
}

# Start backend
Write-Host "`nStarting FastAPI backend..." -ForegroundColor Green
$backendJob = Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$BackendDir'; & '$VenvPython' -m app.main"
) -PassThru

# Wait for backend
Start-Sleep -Seconds 3

# Start frontend
Write-Host "Starting Vite frontend..." -ForegroundColor Green
$frontendJob = Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$FrontendDir'; npm run dev"
) -PassThru

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "Services Running:" -ForegroundColor Cyan
Write-Host "  Backend:  http://localhost:8000" -ForegroundColor White
Write-Host "  Frontend: http://localhost:3000" -ForegroundColor White
Write-Host "  API Docs: http://localhost:8000/docs" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "`nClose the PowerShell windows to stop services." -ForegroundColor Gray
Write-Host "Or press Ctrl+C here to terminate all.`n" -ForegroundColor Gray

# Keep script running and handle cleanup
try {
    while ($true) {
        Start-Sleep -Seconds 1
        if (-not (Get-Process -Id $backendJob.Id -ErrorAction SilentlyContinue)) {
            Write-Host "`nBackend process ended." -ForegroundColor Red
            break
        }
        if (-not (Get-Process -Id $frontendJob.Id -ErrorAction SilentlyContinue)) {
            Write-Host "`nFrontend process ended." -ForegroundColor Red
            break
        }
    }
}
catch {
    Write-Host "`nShutting down..." -ForegroundColor Yellow
}
finally {
    if (Get-Process -Id $backendJob.Id -ErrorAction SilentlyContinue) {
        Stop-Process -Id $backendJob.Id -Force
    }
    if (Get-Process -Id $frontendJob.Id -ErrorAction SilentlyContinue) {
        Stop-Process -Id $frontendJob.Id -Force
    }
    Write-Host "All services stopped." -ForegroundColor Green
}