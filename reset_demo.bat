@echo off
REM Drishti SOC - wipe all data for a clean demo (stop the server first!) (Owner: Yash)
cd /d %~dp0
call venv\Scripts\activate
if exist data\drishti.db del data\drishti.db
if exist data\login_model.joblib del data\login_model.joblib
python tools\make_baseline.py
python -m detection.ml_anomaly train
echo Clean database ready. Now run start_server.bat
pause
