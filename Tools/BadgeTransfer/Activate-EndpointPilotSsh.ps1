$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$station = $env:COMPUTERNAME.ToUpperInvariant()
$target = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\ATS\BadgeTransfer' -Name TargetStation -ErrorAction SilentlyContinue
if ($null -eq $target) { $target = 'WIPESTATION' }
if ($target -cnotin 'WIPESTATION','MC03-RCVNG-STTN' -or $station -cnotin 'SHIPPINGSTATION',$target) {
    throw 'Station is outside the approved route.'
}
$root = Join-Path $env:ProgramData 'ATS\BadgeTransfer'
$candidate = Join-Path $root 'sshd-candidate.conf'
$backup = Join-Path $root 'sshd-before-pilot.conf'
$live = Join-Path $env:ProgramData 'ssh\sshd_config'
$exe = Join-Path $env:windir 'System32\OpenSSH\sshd.exe'
if ((Get-Service AtsBadgeTransfer).Status -ne 'Running' -or (Test-Path $backup)) {
    throw 'Pilot SSH activation has unexpected local state.'
}
& $exe -t -f $candidate
if ($LASTEXITCODE -ne 0) { throw 'Invalid staged SSH configuration.' }
$admin = "user=atsadmin,host=$station,addr=10.10.0.162"
$oldPolicy = @(& $exe -T -f $live -C $admin)
if ($LASTEXITCODE -ne 0) { throw 'Unable to verify the current admin SSH policy.' }
$newPolicy = @(& $exe -T -f $candidate -C $admin |
    Where-Object { $_ -notmatch '^subsystem ats-badge-transfer-v1 ' })
if ($LASTEXITCODE -ne 0 -or (Compare-Object $oldPolicy $newPolicy)) {
    throw 'The staged configuration changes the existing admin SSH policy.'
}
$original = [IO.File]::ReadAllBytes($live)
[IO.File]::WriteAllBytes($backup,$original)
try {
    [IO.File]::WriteAllBytes($live,[IO.File]::ReadAllBytes($candidate))
    Restart-Service -Name sshd
    if ((Get-Service sshd).Status -ne 'Running') { throw 'SSH service did not restart.' }
    [IO.File]::WriteAllText((Join-Path $root 'sshd-activation.txt'),'active')
} catch {
    [IO.File]::WriteAllBytes($live,$original)
    Start-Service -Name sshd -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText((Join-Path $root 'sshd-activation.txt'),'rolled-back')
    throw
}
