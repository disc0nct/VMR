@echo off
echo Stopping VMR Windows...
taskkill /FI "WindowTitle eq VMR Backend*" /T /F 2>nul
taskkill /FI "WindowTitle eq VMR Frontend*" /T /F 2>nul
REM Fallback: kill node processes on 3001 and 3000
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :3001 ^| findstr LISTENING') do taskkill /PID %%a /F 2>nul
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :3000 ^| findstr LISTENING') do taskkill /PID %%a /F 2>nul
echo Stopped. Check Task Manager if any node.exe remains.
pause
