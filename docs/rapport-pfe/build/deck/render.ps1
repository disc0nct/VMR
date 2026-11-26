# Visual QA: render through real PowerPoint, not LibreOffice.
#
#   powershell -File .\render.ps1 -Path ..\..\VMR-Defense-General.pptx -OutDir $env:TEMP\qa\general
#
# Two things that waste an afternoon if you do not know them: the script EXITS 1 EVEN ON
# SUCCESS (the COM release in `finally` sets $LASTEXITCODE), so judge it by the exported
# files and not by the exit code; and a stray POWERPNT from a previous run holds the file
# open, so kill it first with `Get-Process POWERPNT | Stop-Process -Force`.
param(
  [string]$Path = "docs\rapport-pfe\VMR-Defense-General.pptx",
  [string]$OutDir = "docs\rapport-pfe\build\deck\render"
)
$ErrorActionPreference = "Stop"
$Path = (Resolve-Path $Path).Path
if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$app = New-Object -ComObject PowerPoint.Application
try {
  $pres = $app.Presentations.Open($Path, $true, $false, $false)
  $pres.Export($OutDir, "PNG", 1920, 1080)
  $pres.Close()
  Write-Output "exported to $OutDir"
} finally {
  try { $app.Quit() } catch {}
  [System.Runtime.InteropServices.Marshal]::ReleaseComObject($app) | Out-Null
}
Get-ChildItem $OutDir | Select-Object Name, Length | Format-Table -AutoSize
