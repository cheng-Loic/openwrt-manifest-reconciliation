@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "PYTHONUTF8=1"
set "PYTHONOPTIMIZE="
set "EXE=F:\ARIS-tools\runtime\python\cpython-3.12.13-windows-x86_64-none\python.exe"
if exist "%EXE%" (
  "%EXE%" -B replay.py
) else (
  py -3.12 -B replay.py
)
set "RC=%errorlevel%"
popd
if not "%RC%"=="0" echo FAILED - see message above.
if "%RC%"=="0" echo PASS - tables, decisions and Debian fields verified.
if /i not "%~1"=="--batch" pause
exit /b %RC%
