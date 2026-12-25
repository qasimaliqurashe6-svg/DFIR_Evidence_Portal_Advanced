@echo off
start "DFIR Backend" cmd /k "cd /d "%~dp0backend" && if not exist .venv py -3 -m venv .venv && call .venv\Scripts\activate && python -m pip install -r requirements.txt && uvicorn main:app --host 127.0.0.1 --port 8000"
timeout /t 3 >nul
start "DFIR Frontend" cmd /k "cd /d "%~dp0frontend" && if not exist node_modules call npm install && call npm run dev"
