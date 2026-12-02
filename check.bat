@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "RAYNEO_TEST_BROWSER=1"
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 echo Run install.bat first.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" -X utf8 RayNeo_Log_Tool.py --smoke-test --smoke-test-output health-check.json > health-check.log 2>&1
if errorlevel 1 (
 echo FAIL. See health-check.json and health-check.log.
 pause
 exit /b 1
)
echo PASS. See health-check.json.
pause
exit /b 0
