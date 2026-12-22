param(
    [int]$Interval = 3,
    [string]$OutputPath = "$PSScriptRoot\data\events.jsonl"
)

$ErrorActionPreference = "Stop"

$OutputDirectory = Split-Path -Parent $OutputPath

if (-not (Test-Path $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$SeenProcesses = @{}
$Utf8 = New-Object System.Text.UTF8Encoding($false)

Write-Host "evaVx Windows Agent started."
Write-Host "Hostname: $env:COMPUTERNAME"
Write-Host "Output: $OutputPath"
Write-Host "Interval: $Interval seconds"
Write-Host "Press Ctrl+C to stop."

while ($true) {
    try {
        $Processes = Get-CimInstance -ClassName Win32_Process

        foreach ($Process in $Processes) {
            $ProcessId = [uint32]$Process.ProcessId
            $ParentId = [uint32]$Process.ParentProcessId

            $CreationDate = [string]$Process.CreationDate
            $ProcessKey = "$ProcessId|$CreationDate"

            if ($SeenProcesses.ContainsKey($ProcessKey)) {
                continue
            }

            $SeenProcesses[$ProcessKey] = $true

            $EventId = [guid]::NewGuid().ToString()

            $Event = @{
                schema_version = "1.0"
                event_id = $EventId
                timestamp = [DateTime]::UtcNow.ToString("o")
                hostname = $env:COMPUTERNAME
                platform = "windows"
                category = "process"
                event_type = "process_observed"
                severity = "informational"
                username = $env:USERNAME
                process = @{
                    pid = $ProcessId
                    parent_pid = $ParentId
                    executable = $Process.ExecutablePath
                    command_line = $Process.CommandLine
                    sha256 = $null
                }
                source = "evavx-windows-agent"
                details = @{
                    collector = "Win32_Process"
                    creation_date = $CreationDate
                    synthetic = $false
                }
            }

            $Json = $Event | ConvertTo-Json -Compress -Depth 8

            [System.IO.File]::AppendAllText(
                $OutputPath,
                $Json + [Environment]::NewLine,
                $Utf8
            )

            Write-Host "[EVENT] PID=$ProcessId EXE=$($Process.ExecutablePath)"
        }
    }
    catch {
        Write-Warning "Collection error: $_"
    }

    Start-Sleep -Seconds $Interval
}
