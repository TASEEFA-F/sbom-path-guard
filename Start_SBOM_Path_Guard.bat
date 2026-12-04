@echo off
cd /d "%~dp0"
echo Starting SBOM-Path-Guard. Your browser will open. Close this window to stop.
python -m sbompath gui
if errorlevel 1 (
  echo.
  echo Python was not found. Install Python 3.9 or later from python.org, tick "Add Python to PATH", then run this file again.
  pause
)
