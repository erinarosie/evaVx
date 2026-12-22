$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Bin = Join-Path $Root "bin"
$Data = Join-Path $Root "data\live"
$Config = Join-Path $Root "config"

New-Item -ItemType Directory -Force -Path $Data | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Root "data\auth") | Out-Null

$Events = Join-Path $Data "events.jsonl"
$Alerts = Join-Path $Data "alerts.jsonl"
$Timeline = Join-Path $Data "timeline.json"
$Graph = Join-Path $Data "process_graph.json"
$Iocs = Join-Path $Root "data\intel\iocs.json"
$Brain = Join-Path $Data "brain_report.json"
$AuthDb = Join-Path $Root "data\auth\users.db"
$ApiDb = Join-Path $Data "events.db"
if ([string]::IsNullOrWhiteSpace($env:EVAVX_AUTH_DB)) {
    $env:EVAVX_AUTH_DB = $AuthDb
}
$Interval = if ($env:EVAVX_INTERVAL) { $env:EVAVX_INTERVAL } else { "3" }

$WatcherLog = Join-Path $Data "watcher.log"
$ServerLog = Join-Path $Data "server.log"

$Watcher = Join-Path $Bin "evavx-watch.exe"
$Server = Join-Path $Bin "evavx-server.exe"

foreach ($File in @($Watcher, $Server, (Join-Path $Config "windows_vxrules.json"), (Join-Path $Config "windows_fim_paths.json"), $Iocs)) {
    if (!(Test-Path $File)) {
        throw "Required file missing: $File"
    }
}

if (!(Test-Path $Timeline)) { Set-Content -Path $Timeline -Value "[]" }
if (!(Test-Path $Graph)) { Set-Content -Path $Graph -Value "{}" }

$WatcherProcess = $null
$ServerProcess = $null

try {
    Write-Host "Starting evaVx Windows endpoint monitoring..."

    $WatcherArgs = @(
        $Events, $Alerts,
        (Join-Path $Config "windows_vxrules.json"),
        $Interval, $Timeline, $Graph, $Iocs, $Brain
    )

    $WatcherProcess = Start-Process -FilePath $Watcher `
        -ArgumentList $WatcherArgs `
        -WorkingDirectory $Root `
        -RedirectStandardOutput $WatcherLog `
        -RedirectStandardError (Join-Path $Data "watcher-error.log") `
        -PassThru

    Start-Sleep -Seconds 3

    if ($WatcherProcess.HasExited) {
        throw "Endpoint watcher exited during startup. Check $WatcherLog"
    }

    Write-Host "Starting evaVx API server..."

    $ServerArgs = @($Events, $Alerts, $Timeline, $Iocs, $ApiDb)

    $ServerProcess = Start-Process -FilePath $Server `
        -ArgumentList $ServerArgs `
        -WorkingDirectory $Root `
        -RedirectStandardOutput $ServerLog `
        -RedirectStandardError (Join-Path $Data "server-error.log") `
        -PassThru

    Start-Sleep -Seconds 3

    if ($ServerProcess.HasExited) {
        throw "API server exited during startup. Check $ServerLog"
    }

    Write-Host ""
    Write-Host "evaVx is running."
    Write-Host "API: http://127.0.0.1:8080"
    Write-Host "Press Ctrl+C to stop."

    while (!$ServerProcess.HasExited -and !$WatcherProcess.HasExited) {
        Start-Sleep -Seconds 2
    }

    if ($WatcherProcess.HasExited) {
        Write-Warning "Endpoint watcher stopped. Check $WatcherLog"
    }
}
finally {
    foreach ($Process in @($ServerProcess, $WatcherProcess)) {
        if ($null -ne $Process -and !$Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
