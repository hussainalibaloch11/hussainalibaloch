@echo off
rem HussainTool launcher (run from inside .engine; Drop/Result are ..\Drop ..\Result)
rem
rem The UI core is CPython 3.14 bytecode and the magic is version-exact: 3.15
rem raises "bad magic number" and 3.13 cannot even read the file. Every
rem fallback below asks the interpreter for its own version first, so a
rem machine with only 3.15 gets an honest one-line fix instead of a wall.
setlocal EnableExtensions
cd /d "%~dp0"

set "PY=%~dp0python314\python.exe"
if not exist "%PY%" set "PY="
if defined PY (
    "%PY%" -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >nul 2>nul || set "PY="
)
for %%D in ("%~dp0..") do set "HUSSAIN_TOOL_DIR=%%~fD"

if not defined PY (
    for /f "delims=" %%I in ('py -3.14 -c "import sys;print(sys.executable)" 2^>nul') do (
        if not defined PY set "PY=%%I"
    )
)
if not defined PY (
    for /f "delims=" %%I in ('python3.14 -c "import sys;print(sys.executable)" 2^>nul') do (
        if not defined PY set "PY=%%I"
    )
)
rem last resort: any python on PATH, but only if it really is 3.14
if not defined PY (
    for /f "delims=" %%I in ('python -c "import sys;print(sys.executable if sys.version_info[:2]==(3,14) else '')" 2^>nul') do (
        if not defined PY set "PY=%%I"
    )
)
if not defined PY (
    for /f "delims=" %%I in ('py -c "import sys;print(sys.executable if sys.version_info[:2]==(3,14) else '')" 2^>nul') do (
        if not defined PY set "PY=%%I"
    )
)

if not defined PY (
    echo CPython 3.14 not found; run install.bat 1>&2
    exit /b 1
)

chcp 65001 <nul >nul 2>nul
set "PYTHONDONTWRITEBYTECODE=1"
"%PY%" -X utf8 "%~dp0hussain_patch.py" %*
set "EC=%ERRORLEVEL%"
endlocal & exit /b %EC%
