@echo off
REM Drishti SOC - start the server (Owner: Yash)
cd /d %~dp0
call venv\Scripts\activate
echo Dashboard: http://localhost:8000
uvicorn server.main:app --host 0.0.0.0 --port 8000
pause
