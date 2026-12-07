@echo off
setlocal
set "VS_DIR=C:\Program Files\Microsoft Visual Studio\18\Professional"
if not exist "%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat" (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VS_DIR=%%i"
)
call "%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

cmake -Wno-dev -S "%~dp0." -B "%~dp0build" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
if errorlevel 1 exit /b 1

cmake --build "%~dp0build" --parallel
if errorlevel 1 exit /b 1

REM Clear read-only flags on FetchContent .git pack files so Explorer can freely move/delete build/
attrib -R "%~dp0build\_deps\*" /S /D >nul 2>&1

if "%1"=="--test" (
    ctest --test-dir "%~dp0build" --output-on-failure
    if errorlevel 1 exit /b 1
)
exit /b 0
