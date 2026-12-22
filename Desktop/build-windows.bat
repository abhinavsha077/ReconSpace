@echo off
rem Builds the ReconSpace Windows installer (Desktop\dist\ReconSpace-Setup-<version>.exe).
rem Needs Node.js 20+ and an internet connection. Run from this folder.
setlocal
cd /d "%~dp0"
call npm ci || goto :fail
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\prepare-engine.ps1 || goto :fail
call npx electron-builder --win nsis --x64 --publish never || goto :fail
echo.
echo Installer ready in %~dp0dist
exit /b 0
:fail
echo Build failed.
exit /b 1
