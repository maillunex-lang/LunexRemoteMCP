# Windows M3.14 acceptance probe: read-only, no restart or configuration changes.
# Do not display credentials, secrets or file contents.
$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName 'LunexRemoteAgent' -ErrorAction Stop
$info = Get-ScheduledTaskInfo -TaskName 'LunexRemoteAgent'
$agents = @(Get-CimInstance Win32_Process -Filter "name='python.exe'" |
    Where-Object { $_.CommandLine -match 'LunexRemoteMCP' -and $_.CommandLine -match 'monitor' })
$vpn = [bool](Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue)
[PSCustomObject]@{
    AgentTaskState = [string]$task.State
    LastResult = $info.LastTaskResult
    LastRunTime = $info.LastRunTime.ToString('s')
    LogonType = [string]$task.Principal.LogonType
    AgentProcessCount = $agents.Count
    ReadonlyWorkerOptIn = [bool](@($agents | Where-Object {
        $_.CommandLine -match '--readonly-work'
    }).Count)
    VPNProcessRunning = $vpn
    RequiresServerHeartbeatCheck = $true
} | Format-List
# Final acceptance requires the gateway heartbeat to ADVANCE after the reboot.
