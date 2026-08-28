Write-Host "Stopping VMR Windows..." -ForegroundColor Yellow
Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object {
  try { $c = Get-NetTCPConnection -OwningProcess $_.Id -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 3000,3001 }
        if ($c) { Write-Host "Killing node PID $($_.Id) on port $($c.LocalPort)" -ForegroundColor Gray; Stop-Process -Id $_.Id -Force }
  } catch {}
}
# Also kill by window title
Get-Process | Where-Object { $_.MainWindowTitle -like "VMR Backend*" -or $_.MainWindowTitle -like "VMR Frontend*" } | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host "Stopped. If ports still busy, check Task Manager -> node.exe" -ForegroundColor Green
