@echo off
REM ============================================================================
REM  VMR - Windows Native Run (compatibility shim)
REM
REM  This file used to be a second, independent copy of the launcher. Two
REM  copies meant two security postures: this one printed "Starting VMR in
REM  PRODUCTION mode" while never setting NODE_ENV, so the default launcher
REM  looked production-hardened when it was not.
REM
REM  It now delegates to run-windows.ps1, which is the single supported
REM  launcher and is the only place the production gate lives.
REM
REM    run-windows.bat              -> local DEVELOPMENT mode (default).
REM                                     Compiled production builds, but
REM                                     NODE_ENV is NOT "production", and it
REM                                     is NOT a production security boundary.
REM    run-windows.bat -Production  -> real production mode. Refuses to start
REM                                     unless every prerequisite is satisfied.
REM
REM  Equivalent PowerShell invocations:
REM    powershell -ExecutionPolicy Bypass -File .\run-windows.ps1
REM    powershell -ExecutionPolicy Bypass -File .\run-windows.ps1 -Production
REM ============================================================================
cd /d %~dp0

where powershell >nul 2>&1
if errorlevel 1 (
  echo Windows PowerShell not found - it is required to launch VMR.
  exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-windows.ps1" %*
exit /b %ERRORLEVEL%
