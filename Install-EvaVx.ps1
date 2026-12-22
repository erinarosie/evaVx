$ErrorActionPreference = "Stop"

$Source = Split-Path -Parent $MyInvocation.MyCommand.Path
$Destination = Join-Path $env:LOCALAPPDATA "Programs\evaVx"

Write-Host "Installing evaVx to $Destination"

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
Copy-Item -Path (Join-Path $Source "*") -Destination $Destination -Recurse -Force

Write-Host ""
Write-Host "Installation completed."
Write-Host "To start evaVx, run:"
Write-Host "  powershell -ExecutionPolicy Bypass -File `"$Destination\scripts\start.ps1`""
