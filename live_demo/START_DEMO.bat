@echo off
cd /d "%~dp0"
wsl -d kali-linux python3 demo.py
pause
