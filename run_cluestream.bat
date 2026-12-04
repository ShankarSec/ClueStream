@echo off
rem CLUESTREAM 1.0.0 Windows Launcher
set SCRIPT_DIR=%~dp0
python "%SCRIPT_DIR%cluestream\entry.py" %*
