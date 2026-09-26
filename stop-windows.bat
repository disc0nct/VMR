@echo off
REM ============================================================================
REM  VMR - Windows Native Stop (compatibility shim)
REM
REM  This file used to be a SECOND, independent implementation of the stop
REM  logic (netstat + taskkill), with its own, weaker idea of "stopped": it
REM  printed "Stopped." and exited 0 whether or not it had freed 3000/3001.
REM  Two implementations meant two verdicts, and only one of them was checked.
REM
REM  It now delegates to stop-windows.ps1, which is the single supported stop
REM  path and the only place the "the ports are actually free" postcondition
REM  lives. That script exits NONZERO and names the holding PID when a port is
REM  still bound after the stop - the verdict this shim forwards and shows.
REM
REM  Equivalent PowerShell invocation:
REM    powershell -ExecutionPolicy Bypass -File .\stop-windows.ps1
REM ============================================================================
cd /d %~dp0

where powershell >nul 2>&1
if errorlevel 1 (
  echo Windows PowerShell not found - it is required to stop VMR.
  exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop-windows.ps1" %*
set "VMR_STOP_EXIT=%ERRORLEVEL%"
echo.
if not "%VMR_STOP_EXIT%"=="0" (
  echo ==========================================================================
  echo  VMR DID NOT STOP CLEANLY ^(exit %VMR_STOP_EXIT%^).
  echo  One or more ports are still held; the PID that holds each one is named
  echo  above. Close that process (or re-run this once it is gone) and try again.
  echo ==========================================================================
) else (
  echo ==========================================================================
  echo  VMR is stopped: the ports it uses are free.
  echo ==========================================================================
)
REM Keep the historical double-click behaviour without breaking a caller that
REM reads the exit code.
if not defined VMR_NONINTERACTIVE pause
exit /b %VMR_STOP_EXIT%
