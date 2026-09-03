@echo off
echo Stopping VMR Windows...
taskkill /FI "WindowTitle eq VMR Backend*" /T /F 2>nul
taskkill /FI "WindowTitle eq VMR Frontend*" /T /F 2>nul
REM Fallback: kill node processes on 3001 and 3000 (exact port + trailing space, so :13001/:30010 never match)
for /f "tokens=5" %%a in ('netstat -ano ^| findstr /R /C:":3001 " ^| findstr LISTENING') do taskkill /PID %%a /F 2>nul
for /f "tokens=5" %%a in ('netstat -ano ^| findstr /R /C:":3000 " ^| findstr LISTENING') do taskkill /PID %%a /F 2>nul
REM Sweep portless dev watchers (stale tsx watch / next dev) that would steal the ports later
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter 'Name=''node.exe''' | Where-Object { $_.CommandLine -match 'tsx.*\s+watch|next dev' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo Stopped. Check Task Manager if any node.exe remains.
pause
