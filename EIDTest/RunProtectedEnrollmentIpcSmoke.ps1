param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [Parameter(Mandatory = $true)][string]$Dll
)

$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).ProviderPath
$Dll = (Resolve-Path -LiteralPath $Dll).ProviderPath
$taskName = 'EidProtectedIpcSmoke-' + [Guid]::NewGuid().ToString('N')
$log = Join-Path ([System.IO.Path]::GetTempPath()) ($taskName + '.log')
$action = New-ScheduledTaskAction -Execute $Executable -Argument ('"{0}" "{1}"' -f $Dll, $log)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
$created = $false

try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
    $created = $true
    $started = (Get-Date).AddSeconds(-2)
    Start-ScheduledTask -TaskName $taskName
    $deadline = (Get-Date).AddMinutes(2)
    do {
        Start-Sleep -Milliseconds 500
        $task = Get-ScheduledTask -TaskName $taskName
        $info = Get-ScheduledTaskInfo -TaskName $taskName
        if ($info.LastRunTime -ge $started -and $task.State -eq 'Ready') {
            if ($info.LastTaskResult -ne 0) {
                throw "Protected enrollment IPC smoke exited with task result $($info.LastTaskResult)."
            }
            if (!(Test-Path -LiteralPath $log)) {
                throw 'Protected enrollment IPC smoke produced no test log.'
            }
            return
        }
    } while ((Get-Date) -lt $deadline)

    throw 'Protected enrollment IPC smoke timed out.'
}
finally {
    if ($created) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    if (Test-Path -LiteralPath $log) {
        Get-Content -LiteralPath $log
        Remove-Item -LiteralPath $log
    }
}
