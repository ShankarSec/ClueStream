@echo off
REM CLUESTREAM live collector launcher for Windows.
REM Set CLUESTREAM_CONFIG to your config file, then run with NSSM:
REM   nssm install ClueStreamCollector "%~dp0run_collector.bat"

setlocal
set "APP_DIR=%~dp0.."
set "CLUESTREAM_CONFIG=%APP_DIR%\config_collect.yaml"
if not exist "%APP_DIR%\.venv\Scripts\cluestream.exe" (
  echo [ERROR] Virtual environment not found. Run setup_live.bat first.
  exit /b 1
)
"%APP_DIR%\.venv\Scripts\cluestream.exe" live --no-browser
endlocal
