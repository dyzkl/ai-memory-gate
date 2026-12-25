@echo off
chcp 65001 >nul
rem R3: single install entry is install.ps1. This file is a thin compatibility shim.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -Mode auto
if errorlevel 1 (
  echo.
  echo INSTALL_NEEDS_ATTENTION - see message above (use install.ps1 -Mode host^|client^|upgrade^|uninstall^|status).
  pause
)
