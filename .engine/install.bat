@echo off
rem Hussain Tool V133 - quiet Windows installer.
rem Success output is exactly two lines: Installation complete. / Run: hussain
rem Every internal step is written to the install log.
setlocal EnableExtensions DisableDelayedExpansion

set "SCRIPT_VERSION=V133"
set "FORCE=0"
set "NO_DEPS=0"
set "PY_OVERRIDE="

set "SRC_ENGINE=%~dp0"
if "%SRC_ENGINE:~-1%"=="\" set "SRC_ENGINE=%SRC_ENGINE:~0,-1%"
for %%I in ("%SRC_ENGINE%") do set "SRC_NAME=%%~nxI"
if /i "%SRC_NAME%"==".engine" (
    for %%I in ("%SRC_ENGINE%\..") do set "ROOT=%%~fI"
) else (
    set "ROOT=%SRC_ENGINE%"
    if exist "%SRC_ENGINE%\.engine\hussain_patch.py" set "SRC_ENGINE=%SRC_ENGINE%\.engine"
)
set "DEST_ENGINE=%ROOT%\.engine"

set "LOGDIR=%LOCALAPPDATA%\HussainTool"
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>nul
if not exist "%LOGDIR%" set "LOGDIR=%TEMP%"
set "LOG=%LOGDIR%\install.log"
call :note "=== install V133 windows ==="

:parse
if "%~1"=="" goto :parsed
set "ARG=%~1"
if /i "%ARG%"=="-f" goto :arg_force
if /i "%ARG%"=="--force" goto :arg_force
if /i "%ARG%"=="--no-deps" goto :arg_nodeps
if /i "%ARG%"=="--python" goto :arg_python
if /i "%ARG:~0,9%"=="--python=" goto :arg_python_inline
set "FAILMSG=unknown option"
goto :fail
:arg_force
set "FORCE=1"
shift
goto :parse
:arg_nodeps
set "NO_DEPS=1"
shift
goto :parse
:arg_python
shift
if "%~1"=="" (
    set "FAILMSG=--python needs a path"
    goto :fail
)
set "PY_OVERRIDE=%~1"
shift
goto :parse
:arg_python_inline
set "PY_OVERRIDE=%ARG:~9%"
if not defined PY_OVERRIDE (
    set "FAILMSG=--python needs a path"
    goto :fail
)
shift
goto :parse

:parsed
call :stage
if errorlevel 1 exit /b 1
call :find_python
if errorlevel 1 exit /b 1
call :validate_key
if errorlevel 1 exit /b 1
call :install_deps
if errorlevel 1 exit /b 1
call :run_preflight
if errorlevel 1 exit /b 1
call :write_launchers
if errorlevel 1 exit /b 1
echo Installation complete.
echo Run: hussain
endlocal & exit /b 0

:stage
if not exist "%SRC_ENGINE%\hussain_patch.py" goto :die_no_runtime
if /i not "%SRC_ENGINE%"=="%DEST_ENGINE%" (
    robocopy "%SRC_ENGINE%" "%DEST_ENGINE%" /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 /XD __pycache__ .hussain_tool .git backups rollback /XF error.log *.log luac.out >>"%LOG%" 2>&1
    if errorlevel 8 goto :die_copy
)
if not exist "%DEST_ENGINE%\hussain_patch.py" goto :die_no_runtime
if not exist "%DEST_ENGINE%\hussain.pyc" goto :die_no_runtime
if not exist "%DEST_ENGINE%\hussain_key.json" goto :die_no_runtime

mkdir "%DEST_ENGINE%\csv\pubg" >nul 2>nul
mkdir "%DEST_ENGINE%\csv\bgmi" >nul 2>nul
if not exist "%DEST_ENGINE%\csv\pubg\PUBG.csv" if exist "%DEST_ENGINE%\PUBG.csv" move /y "%DEST_ENGINE%\PUBG.csv" "%DEST_ENGINE%\csv\pubg\PUBG.csv" >>"%LOG%" 2>&1
if not exist "%DEST_ENGINE%\csv\bgmi\BGMI.csv" if exist "%DEST_ENGINE%\BGMI.csv" move /y "%DEST_ENGINE%\BGMI.csv" "%DEST_ENGINE%\csv\bgmi\BGMI.csv" >>"%LOG%" 2>&1
if not exist "%DEST_ENGINE%\csv\pubg\PUBG.csv" goto :die_no_csv
if not exist "%DEST_ENGINE%\csv\bgmi\BGMI.csv" goto :die_no_csv

for %%F in (luac_patched luac_deep lua_patched luadec.fresh repak unluac_rs PakTool.py paktool run.bat install.bat preflight.py) do if exist "%DEST_ENGINE%\%%F" attrib +x "%DEST_ENGINE%\%%F" >nul 2>nul
echo V133>"%DEST_ENGINE%\VERSION"
call :note "runtime staged"
exit /b 0

:find_python
set "PYCMD="
if defined PY_OVERRIDE goto :py_override
set "BUNDLED=%DEST_ENGINE%\python314\python.exe"
if exist "%BUNDLED%" (
    "%BUNDLED%" -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
    if not errorlevel 1 set "PYCMD="%BUNDLED%""
)
if defined PYCMD goto :have_python
py -3.14 -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
if not errorlevel 1 set "PYCMD=py -3.14"
if defined PYCMD goto :have_python
python3.14 -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
if not errorlevel 1 set "PYCMD=python3.14"
if defined PYCMD goto :have_python
python -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
if not errorlevel 1 set "PYCMD=python"
if defined PYCMD goto :have_python
py -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
if not errorlevel 1 set "PYCMD=py"
if defined PYCMD goto :have_python
goto :die_python

:py_override
if exist "%PY_OVERRIDE%" (
    "%PY_OVERRIDE%" -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
    if not errorlevel 1 (
        set "PYCMD="%PY_OVERRIDE%""
        goto :have_python
    )
)
%PY_OVERRIDE% -c "import sys; raise SystemExit(0 if sys.version_info[:2]==(3,14) else 1)" >>"%LOG%" 2>&1
if not errorlevel 1 (
    set "PYCMD=%PY_OVERRIDE%"
    goto :have_python
)
goto :die_python

:have_python
%PYCMD% -c "import sys; print(sys.executable, sys.version_info[:3])" >>"%LOG%" 2>&1
exit /b 0

:validate_key
if not exist "%DEST_ENGINE%\license_setup.py" goto :die_no_keyfile
%PYCMD% -X utf8 "%DEST_ENGINE%\license_setup.py" >>"%LOG%" 2>&1
if errorlevel 1 goto :die_keyfile
call :note "tool key file valid"
exit /b 0

:install_deps
if "%NO_DEPS%"=="1" exit /b 0
%PYCMD% -c "import rich,Crypto,lz4,zstandard,gmalg" >>"%LOG%" 2>&1
if not errorlevel 1 goto :deps_ready
%PYCMD% -m ensurepip --upgrade >>"%LOG%" 2>&1
%PYCMD% -m pip --version >>"%LOG%" 2>&1
if errorlevel 1 goto :die_pip
set "PIPFLAGS=--upgrade --quiet --disable-pip-version-check"
if "%FORCE%"=="1" set "PIPFLAGS=--upgrade --force-reinstall --quiet --disable-pip-version-check"
%PYCMD% -m pip install %PIPFLAGS% rich pycryptodome lz4 zstandard gmalg >>"%LOG%" 2>&1
if errorlevel 1 goto :die_deps
:deps_ready
call :note "python packages ready"
exit /b 0

:run_preflight
if "%NO_DEPS%"=="1" exit /b 0
set "HUSSAIN_TOOL_DIR=%ROOT%"
set "PFJSON=%TEMP%\hussain_preflight_%RANDOM%.json"
%PYCMD% -X utf8 "%DEST_ENGINE%\preflight.py" --json >"%PFJSON%" 2>>"%LOG%"
if errorlevel 2 goto :die_preflight
rem Drop/Result are runtime folders created by paths.ensure_dirs(), not install artifacts.
%PYCMD% -c "import json,sys; d=json.load(open(sys.argv[1],encoding='utf-8')); bad=[i for i in d.get('items',[]) if not i.get('ok',False) and i.get('kind') not in ('tool','dir')]; c=d.get('counts',{}); raise SystemExit(0 if c.get('total',0) and not bad else 1)" "%PFJSON%" >>"%LOG%" 2>&1
if errorlevel 1 goto :die_preflight_bad
del /q "%PFJSON%" >nul 2>nul
call :note "preflight passed"
exit /b 0

:write_launchers
if exist "%ROOT%\hussain.cmd" del /q "%ROOT%\hussain.cmd" >nul 2>nul
if exist "%ROOT%\hussain-paktool.cmd" del /q "%ROOT%\hussain-paktool.cmd" >nul 2>nul
set "BIN_DIR=%USERPROFILE%\bin"
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%" >nul 2>nul
if not exist "%BIN_DIR%" goto :die_bin
set "SHIM_DIR=%LOCALAPPDATA%\Microsoft\WindowsApps"
if not exist "%SHIM_DIR%" mkdir "%SHIM_DIR%" >nul 2>nul

call :write_bin_launcher "%BIN_DIR%"
if errorlevel 1 goto :die_launcher
if /i not "%SHIM_DIR%"=="%BIN_DIR%" call :write_bin_launcher "%SHIM_DIR%"
if errorlevel 1 goto :die_launcher

findstr /F:/ /C:"hussain_patch.py" "%BIN_DIR%\hussain.cmd" >nul 2>nul
if errorlevel 1 goto :die_launcher

if not exist "%ROOT%\install.bat" call :write_install_wrapper
findstr /F:/ /C:"Hussain Tool V133 installer wrapper" "%ROOT%\install.bat" >nul 2>nul
if errorlevel 1 call :write_install_wrapper
if not exist "%ROOT%\run.bat" call :write_run_wrapper
findstr /F:/ /C:"Hussain Tool V133 launcher wrapper" "%ROOT%\run.bat" >nul 2>nul
if errorlevel 1 call :write_run_wrapper

echo %PATH% | find /i "%BIN_DIR%" >nul 2>nul
if errorlevel 1 set "PATH=%BIN_DIR%;%PATH%"
set "USERPATH="
for /f "usebackq tokens=2,*" %%A in (`reg query "HKCU\Environment" /v Path 2^>nul`) do set "USERPATH=%%B"
if not defined USERPATH (
    setx PATH "%BIN_DIR%" >nul 2>nul
) else (
    echo %USERPATH% | find /i "%BIN_DIR%" >nul 2>nul
    if errorlevel 1 setx PATH "%USERPATH%;%BIN_DIR%" >nul 2>nul
)
where hussain.cmd >nul 2>nul
if errorlevel 1 goto :die_path
call :note "launcher ready: %BIN_DIR%\hussain.cmd"
exit /b 0

:write_bin_launcher
set "LAUNCH_DIR=%~1"
if not exist "%LAUNCH_DIR%" mkdir "%LAUNCH_DIR%" >nul 2>nul
if not exist "%LAUNCH_DIR%" exit /b 1
> "%LAUNCH_DIR%\hussain.cmd" echo @echo off
>>"%LAUNCH_DIR%\hussain.cmd" echo rem Hussain Tool V133 global launcher - generated by install.bat
>>"%LAUNCH_DIR%\hussain.cmd" echo chcp 65001 ^<nul ^>nul 2^>nul
>>"%LAUNCH_DIR%\hussain.cmd" echo set "PYTHONDONTWRITEBYTECODE=1"
>>"%LAUNCH_DIR%\hussain.cmd" echo set "HUSSAIN_TOOL_DIR=%ROOT%"
>>"%LAUNCH_DIR%\hussain.cmd" echo if exist "%BUNDLED%" (
>>"%LAUNCH_DIR%\hussain.cmd" echo   "%BUNDLED%" -X utf8 "%DEST_ENGINE%\hussain_patch.py" %%*
>>"%LAUNCH_DIR%\hussain.cmd" echo ) else (
>>"%LAUNCH_DIR%\hussain.cmd" echo   %PYCMD% -X utf8 "%DEST_ENGINE%\hussain_patch.py" %%*
>>"%LAUNCH_DIR%\hussain.cmd" echo )
>>"%LAUNCH_DIR%\hussain.cmd" echo exit /b %%ERRORLEVEL%%
findstr /F:/ /C:"hussain_patch.py" "%LAUNCH_DIR%\hussain.cmd" >nul 2>nul
if errorlevel 1 exit /b 1
exit /b 0

:write_install_wrapper
> "%ROOT%\install.bat" echo @echo off
>>"%ROOT%\install.bat" echo rem Hussain Tool V133 installer wrapper. Logic lives in .engine.
>>"%ROOT%\install.bat" echo call "%%~dp0.engine\install.bat" %%*
>>"%ROOT%\install.bat" echo exit /b %%ERRORLEVEL%%
exit /b 0

:write_run_wrapper
> "%ROOT%\run.bat" echo @echo off
>>"%ROOT%\run.bat" echo rem Hussain Tool V133 launcher wrapper. Logic lives in .engine.
>>"%ROOT%\run.bat" echo call "%%~dp0.engine\run.bat" %%*
>>"%ROOT%\run.bat" echo exit /b %%ERRORLEVEL%%
exit /b 0

:move_tree_contents
set "MOVE_SRC=%~1"
set "MOVE_DST=%~2"
mkdir "%MOVE_DST%" >nul 2>nul
for /f "delims=" %%F in ('dir /b /a "%MOVE_SRC%\*" 2^>nul') do call :move_one "%MOVE_SRC%\%%F" "%MOVE_DST%\%%F"
rmdir "%MOVE_SRC%" >nul 2>nul
exit /b 0

:move_one
set "MOVE_ITEM_SRC=%~1"
set "MOVE_ITEM_DST=%~2"
if not exist "%MOVE_ITEM_DST%" goto :move_one_direct
move /y "%MOVE_ITEM_SRC%" "%MOVE_ITEM_DST%.legacy-%RANDOM%%RANDOM%" >>"%LOG%" 2>&1
exit /b 0
:move_one_direct
move /y "%MOVE_ITEM_SRC%" "%MOVE_ITEM_DST%" >>"%LOG%" 2>&1
exit /b 0

:note
>>"%LOG%" echo %*
exit /b 0

:die_no_runtime
set "FAILMSG=runtime incomplete"
goto :fail
:die_copy
set "FAILMSG=runtime copy failed"
goto :fail
:die_no_csv
set "FAILMSG=missing nested PUBG or BGMI CSV"
goto :fail
:die_python
set "FAILMSG=CPython 3.14 required"
goto :fail
:die_no_keyfile
set "FAILMSG=license_setup.py missing"
goto :fail
:die_keyfile
set "FAILMSG=tool key file invalid"
goto :fail
:die_pip
set "FAILMSG=pip unavailable"
goto :fail
:die_deps
set "FAILMSG=python package install failed"
goto :fail
:die_preflight
set "FAILMSG=preflight crashed"
goto :fail
:die_preflight_bad
set "FAILMSG=preflight gate failed"
goto :fail
:die_bin
set "FAILMSG=cannot create launcher directory"
goto :fail
:die_launcher
set "FAILMSG=launcher verification failed"
goto :fail
:die_path
set "FAILMSG=hussain not found on PATH"
goto :fail

:fail
echo install failed: %FAILMSG% >&2
call :note "FAIL: %FAILMSG%"
endlocal & exit /b 1
