@echo off
echo Stopping VMR Windows...
REM taskkill /FI "WindowTitle eq ..." does not support wildcards, so the title
REM filters never matched. Kill by listening port instead (exact port + trailing
REM space, so :13001/:30010 never match).
for /f "tokens=5" %%a in ('netstat -ano ^| findstr /R /C:":3001 " ^| findstr LISTENING') do taskkill /PID %%a /T /F 2>nul
for /f "tokens=5" %%a in ('netstat -ano ^| findstr /R /C:":3000 " ^| findstr LISTENING') do taskkill /PID %%a /T /F 2>nul
REM Sweep portless dev watchers (stale tsx watch / next dev) that would steal the ports later
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter 'Name=''node.exe''' | Where-Object { $_.CommandLine -match 'tsx.*\s+watch|next dev' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo Stopped. Check Task Manager if any node.exe remains.
pause
