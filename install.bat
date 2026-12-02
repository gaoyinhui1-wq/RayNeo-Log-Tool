@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto install
echo Creating virtual environment...
where py >nul 2>nul
if errorlevel 1 (
    python -m venv .venv
) else (
    py -3 -m venv .venv
)
if errorlevel 1 goto failed
:install
".venv\Scripts\python.exe" -X utf8 install_live.py
if errorlevel 1 goto failed
echo Installation complete. Run start.bat.
if /i "%~1"=="--quiet" exit /b 0
pause
exit /b 0
:failed
echo Installation failed. See the error above and install.log.
if /i "%~1"=="--quiet" exit /b 1
pause
exit /b 1
