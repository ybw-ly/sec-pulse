@echo off
rem SecPulse - launch in background (no console)
cd /d "%~dp0"
start "" "C:\py\pythonw.exe" -X utf8 "%~dp0server\app.py"
