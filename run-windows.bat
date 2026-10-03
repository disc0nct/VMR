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

REM P2 Task 30: run-windows.ps1 now refuses to report success until BOTH the API
REM (:3001/health) and the console (:3000/login) have passed their readiness
REM checks, and exits NONZERO when either does not. That verdict is only useful
REM if it survives the shim AND is visible: a double-clicked window used to
REM close on failure, so the one thing an operator could act on - "it did not
REM come up" - vanished with the window.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-windows.ps1" %*
set "VMR_EXIT=%ERRORLEVEL%"
echo.
if not "%VMR_EXIT%"=="0" (
  echo ==========================================================================
  echo  VMR DID NOT START ^(exit %VMR_EXIT%^).
  echo  At least one readiness check failed, so this launcher is reporting
  echo  failure on purpose - read the errors above. The VMR Backend / VMR
  echo  Frontend windows it opened are still open so you can see why.
  echo  Close them with .\stop-windows.bat, then try again.
  echo ==========================================================================
) else (
  echo ==========================================================================
  echo  VMR is up: the API and the console both passed their readiness checks.
  echo  Stop it with .\stop-windows.bat
  echo ==========================================================================
)
REM The exit code is the contract. `pause` is interactive-only, so it must not
REM change the code a script or a CI step observes.
if not defined VMR_NONINTERACTIVE pause
exit /b %VMR_EXIT%
