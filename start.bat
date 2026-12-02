@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto missing
if not exist "RayNeo_Log_Tool.py" goto incomplete
echo Starting RayNeo Log Tool (no online dependency check)...
".venv\Scripts\python.exe" -X utf8 RayNeo_Log_Tool.py
if errorlevel 1 goto failed
exit /b 0
:missing
echo Virtual environment is missing. Run install.bat once.
pause
exit /b 1
:incomplete
echo RayNeo_Log_Tool.py is missing. Extract the full tool first.
pause
exit /b 1
:failed
echo Startup failed. See the error above. If a module is missing, run install.bat.
pause
exit /b 1
