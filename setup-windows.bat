@echo off
rem Nova setup for Windows: installs Python and Rust if missing, then runs the examples.
rem Double-click this file, or run it from a Command Prompt inside the nova folder.
setlocal
cd /d "%~dp0"
echo === Nova setup ===

where winget >nul 2>nul
if errorlevel 1 (
  echo winget is missing. Install "App Installer" from the Microsoft Store, then run this again.
  pause & exit /b 1
)

set "PATH=%USERPROFILE%\.cargo\bin;%LOCALAPPDATA%\Programs\Python\Python312;%LOCALAPPDATA%\Programs\Python\Python312\Scripts;%PATH%"

where python >nul 2>nul
if errorlevel 1 (
  echo Installing Python...
  winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
)

where cl >nul 2>nul
if errorlevel 1 if not exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools" (
  echo Installing the Visual Studio C++ Build Tools that Rust needs. This can take 10-20 minutes...
  winget install -e --id Microsoft.VisualStudio.2022.BuildTools --accept-package-agreements --accept-source-agreements --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
)

where cargo >nul 2>nul
if errorlevel 1 (
  echo Installing Rust...
  winget install -e --id Rustlang.Rustup --accept-package-agreements --accept-source-agreements
  "%USERPROFILE%\.cargo\bin\rustup.exe" default stable
)

echo.
python --version || (echo Python is not available yet. Close this window, open a new one and run setup again. & pause & exit /b 1)
cargo --version || (echo Rust is not available yet. Close this window, open a new one and run setup again. & pause & exit /b 1)

echo.
echo === Running hello.nv (the first build takes about a minute) ===
python nova run examples\hello.nv || (echo Something went wrong. Copy the messages above and send them to Claude. & pause & exit /b 1)
echo.
echo === Running shapes.nv ===
python nova run examples\shapes.nv
echo.
where code >nul 2>nul && (
  echo === Installing the Nova extension for VS Code ===
  call code --install-extension "editors\nova-lang-0.5.0.vsix" --force
)
echo.
echo Nova is ready. Run your own program with:  python nova run yourfile.nv
echo In VS Code: File - Open Folder - choose this nova folder, then open any .nv file.
pause
