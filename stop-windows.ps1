Write-Host "Stopping VMR Windows..." -ForegroundColor Yellow
Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object {
  try { $c = Get-NetTCPConnection -OwningProcess $_.Id -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 3000,3001 }
        if ($c) { Write-Host "Killing node PID $($_.Id) on port $($c.LocalPort)" -ForegroundColor Gray; Stop-Process -Id $_.Id -Force }
  } catch {}
}
# Also kill by window title
Get-Process | Where-Object { $_.MainWindowTitle -like "VMR Backend*" -or $_.MainWindowTitle -like "VMR Frontend*" } | Stop-Process -Force -ErrorAction SilentlyContinue
# Sweep dev-mode watchers that may NOT hold a port (stale `tsx watch` / `next dev`
# from earlier runs would steal 3000/3001 the moment the production server stops)
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
  $_.CommandLine -match 'tsx.*\s+watch|next\\dist\\bin\\next" dev|next dev'
} | ForEach-Object { Write-Host "Killing stale dev process PID $($_.ProcessId)" -ForegroundColor Gray; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Write-Host "Stopped. If ports still busy, check Task Manager -> node.exe" -ForegroundColor Green
