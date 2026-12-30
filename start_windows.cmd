@echo off
title SOC Control Room
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 was not found. Please install Python 3.9+ from https://www.python.org/downloads/
  pause
  exit /b 1
)
start "" "http://127.0.0.1:8795"
python soc_server.py
pause
