#!/usr/bin/env python3
"""
Startup script for AI IDS Dashboard.
Runs both FastAPI backend and Vite frontend.
"""
import subprocess
import sys
import os
import signal
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
BACKEND_DIR = PROJECT_ROOT / "backend"
FRONTEND_DIR = PROJECT_ROOT / "frontend"


def run_backend():
    """Start the FastAPI backend server."""
    venv_python = BACKEND_DIR / "venv" / "Scripts" / "python.exe"
    if not venv_python.exists():
        venv_python = BACKEND_DIR / "venv" / "bin" / "python"
    
    if not venv_python.exists():
        print("Creating virtual environment...")
        subprocess.run([sys.executable, "-m", "venv", "venv"], cwd=BACKEND_DIR, check=True)
        print("Installing backend dependencies...")
        subprocess.run([str(venv_python), "-m", "pip", "install", "-r", "requirements.txt"], cwd=BACKEND_DIR, check=True)
    
    print("Starting FastAPI backend on http://localhost:8000")
    return subprocess.Popen(
        [str(venv_python), "-m", "app.main"],
        cwd=BACKEND_DIR,
    )


def run_frontend():
    """Start the Vite frontend dev server."""
    node_modules = FRONTEND_DIR / "node_modules"
    if not node_modules.exists():
        print("Installing frontend dependencies...")
        subprocess.run(["npm", "install"], cwd=FRONTEND_DIR, check=True)
    
    print("Starting Vite frontend on http://localhost:3000")
    return subprocess.Popen(
        ["npm", "run", "dev"],
        cwd=FRONTEND_DIR,
    )


def main():
    print("=" * 60)
    print("AI IDS Dashboard - Starting Services")
    print("=" * 60)
    
    processes = []
    
    try:
        # Start backend
        backend_proc = run_backend()
        processes.append(("Backend", backend_proc))
        time.sleep(3)  # Give backend time to start
        
        # Start frontend
        frontend_proc = run_frontend()
        processes.append(("Frontend", frontend_proc))
        
        print("\n" + "=" * 60)
        print("Services running:")
        print("  Backend:  http://localhost:8000")
        print("  Frontend: http://localhost:3000")
        print("  API Docs: http://localhost:8000/docs")
        print("=" * 60)
        print("\nPress Ctrl+C to stop all services\n")
        
        # Wait for processes
        for name, proc in processes:
            try:
                proc.wait()
            except KeyboardInterrupt:
                break
                
    except KeyboardInterrupt:
        print("\n\nShutting down services...")
    except Exception as e:
        print(f"\nError: {e}")
    finally:
        for name, proc in processes:
            if proc.poll() is None:
                print(f"Stopping {name}...")
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        print("All services stopped.")


if __name__ == "__main__":
    main()