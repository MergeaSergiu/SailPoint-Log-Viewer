@echo off
setlocal
cd /d "%~dp0"
rem Find Python 3: the py launcher, a working "python" (not the Microsoft Store stub), or a normal install.
set "PYEXE="
set "PYARGS="
where py >nul 2>nul && (set "PYEXE=py" & set "PYARGS=-3")
if not defined PYEXE (
  python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul && set "PYEXE=python"
)
if not defined PYEXE for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do if exist "%%~D\python.exe" set "PYEXE=%%~D\python.exe"
if not defined PYEXE for /d %%D in ("%ProgramFiles%\Python3*") do if exist "%%~D\python.exe" set "PYEXE=%%~D\python.exe"
if not defined PYEXE (
  echo Python 3.8 or newer was not found. Install it from https://www.python.org/downloads/
  pause
  exit /b 1
)
"%PYEXE%" %PYARGS% app.py %*
pause
