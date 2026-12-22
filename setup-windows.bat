@echo off
rem Nova setup for Windows, from this folder (for example an unzipped download).
rem It runs install.ps1 with these files: Python, the C++ build tools and Rust if missing, then
rem Nova in %LOCALAPPDATA%\Nova with `nova` on your PATH, the VS Code extension, and a test run.
rem Double-click this file, or run it from a Command Prompt.
setlocal
cd /d "%~dp0"
set "NOVA_SOURCE=%~dp0"
if "%NOVA_SOURCE:~-1%"=="\" set "NOVA_SOURCE=%NOVA_SOURCE:~0,-1%"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
if errorlevel 1 (
  echo Something went wrong. Copy the messages above and send them to Claude.
  pause
  exit /b 1
)
echo.
echo === Running hello.nv ===
if defined NOVA_HOME (set "NOVA_BIN=%NOVA_HOME%\bin") else (set "NOVA_BIN=%LOCALAPPDATA%\Nova\bin")
call "%NOVA_BIN%\nova.cmd" run examples\hello.nv
echo.
echo Nova is ready. Open a new terminal and run:  nova new hello
pause
