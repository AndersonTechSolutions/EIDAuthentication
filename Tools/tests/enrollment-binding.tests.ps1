param([switch]$MachineRecipientFixture)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tools = Split-Path $PSScriptRoot
$onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$sources = @((Join-Path $tools 'BadgeTransfer/EnrollmentCopy.cs'))
if ($onWindows) {
    $sources += (Join-Path $tools 'BadgeTransfer/BoundEnrollmentStorage.cs')
    $sources += (Join-Path $tools 'BadgeTransfer/EndpointProcessJob.cs')
    $sources += (Join-Path $tools 'BadgeTransfer/RecipientKeyMaintenance.cs')
}
Add-Type -Path $sources

function Must-Refuse([string]$Name, [scriptblock]$Run) {
    try { & $Run | Out-Null } catch { return }
    throw "$Name was accepted."
}

# A synthetic public certificate. Its private key is absent.
$cert = [Convert]::FromBase64String('MIIBRTCB7AIJAOw3SUbrulzMMAoGCCqGSM49BAMCMCsxKTAnBgNVBAMMIEFUUyBTeW50aGV0aWMgRW5yb2xsbWVudCBGaXh0dXJlMB4XDTI2MTEyNTIwMjgzM1oXDTI2MTIyNTIwMjgzM1owKzEpMCcGA1UEAwwgQVRTIFN5bnRoZXRpYyBFbnJvbGxtZW50IEZpeHR1cmUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQVPX0rKHXNY8QHuXc3iEcouZri2MSl5++z79wd4UifrRDLvfQI8TnpHdmLoNHK/qVE8gWS5V3ZDFODJy4O8VnJMAoGCCqGSM49BAMCA0gAMEUCIG9pMat9gRJYo0AWX/A9BPqntua2JeugwMbbpHP9n4IjAiEA29Yswlfq1H1DwChLtvE9xy4T2c+EjLW2iaDlcEoF5BY=')
$sha1 = [Security.Cryptography.SHA1]::Create()
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $thumb = $sha1.ComputeHash($cert)
    $approved = $sha256.ComputeHash($cert)
} finally { $sha1.Dispose(); $sha256.Dispose() }

$record = [byte[]]::new(36 + $cert.Length + 12 + 16 + 4)
$record[0] = 2
[BitConverter]::GetBytes([uint16]$cert.Length).CopyTo($record,6)
[BitConverter]::GetBytes([uint16]$cert.Length).CopyTo($record,8)
[BitConverter]::GetBytes([uint16]12).CopyTo($record,10)
[BitConverter]::GetBytes([uint16]($cert.Length+12)).CopyTo($record,12)
[BitConverter]::GetBytes([uint16]16).CopyTo($record,14)
$thumb.CopyTo($record,16)
$cert.CopyTo($record,36)
function New-FixtureCopy([byte[]]$Blob, [string]$User='ian', [string]$Tail="pin=000000`r`n") {
    return ,([Text.Encoding]::UTF8.GetBytes("EIDCARD1`r`naccount=$User`r`ncredential=$([Convert]::ToBase64String($Blob))`r`n$Tail"))
}
$valid = New-FixtureCopy $record
[Ats.BadgeTransfer.EnrollmentCopy]::Validate($valid, 'ian', $approved)
Must-Refuse 'Wrong bound account' { [Ats.BadgeTransfer.EnrollmentCopy]::Validate($valid, 'other', $approved) }
Must-Refuse 'Wrong badge certificate' { [Ats.BadgeTransfer.EnrollmentCopy]::Validate($valid, 'ian', ([byte[]]::new(32))) }
Must-Refuse 'Missing saved PIN' { [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $record 'ian' ''), 'ian', $approved) }
Must-Refuse 'Extra native field' { [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $record 'ian' "pin=000000`r`naccount=other`r`n"), 'ian', $approved) }
Must-Refuse 'Null byte in PIN' {
    [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $record 'ian' ("pin=1" + [char]0 + "12345`r`n")), 'ian', $approved)
}
Must-Refuse 'Overlapping native fields' {
    $wrong = [byte[]]$record.Clone(); $wrong[8] = 1; $wrong[9] = 0
    [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $wrong), 'ian', $approved)
}
Must-Refuse 'Credential with plaintext password format' {
    $wrong = [byte[]]$record.Clone(); $wrong[0] = 1
    [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $wrong), 'ian', $approved)
}
Must-Refuse 'Wrong credential thumbprint' {
    $wrong = [byte[]]$record.Clone(); $wrong[16] = $wrong[16] -bxor 1
    [Ats.BadgeTransfer.EnrollmentCopy]::Validate((New-FixtureCopy $wrong), 'ian', $approved)
}
if ($onWindows) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $account = Get-LocalUser -SID $identity.User
        [Ats.BadgeTransfer.BoundEnrollmentStorage]::RequireLocalAccount($account.Name, $identity.User.Value)
        Must-Refuse 'Mismatched local Windows SID' {
            [Ats.BadgeTransfer.BoundEnrollmentStorage]::RequireLocalAccount($account.Name, 'S-1-5-21-1-2-3-1001')
        }
        if ($identity.IsSystem) { throw 'This fixture must use a non-service account.' }
        $sealed = [System.Collections.Generic.List[string]]::new()
        $fixtureSealer = [Ats.BadgeTransfer.EnrollmentSealer]{ param($fixture); $sealed.Add('called'); return ,$fixture }
        Must-Refuse 'Enrollment export under a non-service identity' {
            [Ats.BadgeTransfer.BoundEnrollmentStorage]::Seal($account.Name, $identity.User.Value, $approved,
                $fixtureSealer, [Threading.CancellationToken]::None)
        }
        if ($sealed.Count -ne 0) { throw 'Unapproved caller accessed the export path.' }
        $copy = [byte[]]$valid.Clone()
        Must-Refuse 'Enrollment import under a non-service identity' {
            [Ats.BadgeTransfer.BoundEnrollmentStorage]::InstallAsync($copy, 'ian', $account.Name, $identity.User.Value,
                $approved, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
        }
        if (@($copy | Where-Object { $_ -ne 0 }).Count -ne 0) { throw 'The rejected import buffer was not cleared.' }
        $statusCheck = [Ats.BadgeTransfer.BoundEnrollmentStorage].GetMethod('IsReady',
            [Reflection.BindingFlags]'NonPublic,Static')
        $ready = "ian`t0x3E9`tsaved`tcard`r`n"
        if (-not $statusCheck.Invoke($null, @($ready, 'ian', [uint32]1001))) { throw 'Valid readiness was refused.' }
        foreach ($status in @(
            "ian`t0x3E9`tsaved`tcard (password changed)`r`n",
            "ian`t0x3E9`tnone`tcard`r`n",
            "ian`t0x3EA`tsaved`tcard`r`n",
            ($ready + $ready)
        )) {
            if ($statusCheck.Invoke($null, @($status, 'ian', [uint32]1001))) {
                throw 'Stale, mismatched or ambiguous native enrollment was marked ready.'
            }
        }
        $cleanup = [Ats.BadgeTransfer.BoundEnrollmentStorage].GetMethod('CleanWorkDirectories',
            [Reflection.BindingFlags]'NonPublic,Static')
        if ($null -eq $cleanup) { throw 'Interrupted enrollment cleanup is missing.' }
        $clean = [Delegate]::CreateDelegate([Action[string,Security.Principal.SecurityIdentifier]], $cleanup)
        $workRoot = Join-Path $env:TEMP ('ATS-WorkCleanup-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $workRoot
        try {
            $workDir = Join-Path $workRoot ('ATS-BadgeTransfer-' + [guid]::NewGuid().ToString('N'))
            $ordinary = Join-Path $workRoot 'unrelated'
            $null = New-Item -ItemType Directory -Path $workDir, $ordinary
            [IO.File]::WriteAllText((Join-Path $workDir 'enrollment.eidcard'), 'synthetic residue')
            [IO.File]::WriteAllText((Join-Path $workDir 'outcome.txt'), 'synthetic outcome')
            [IO.File]::WriteAllText((Join-Path $ordinary 'enrollment.eidcard'), 'must stay')
            $owner = (Get-Acl -LiteralPath $workDir).GetOwner([Security.Principal.SecurityIdentifier])
            $otherOwner = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
            Must-Refuse 'Wrong workspace owner' { $clean.Invoke($workRoot, $otherOwner) }
            if (-not (Test-Path -LiteralPath (Join-Path $workDir 'enrollment.eidcard'))) {
                throw 'Cleanup removed work for an unexpected owner.'
            }
            $unexpected = Join-Path $workDir 'unexpected.txt'
            [IO.File]::WriteAllText($unexpected, 'must stay')
            Must-Refuse 'Unexpected workspace entry' { $clean.Invoke($workRoot, $owner) }
            if (-not (Test-Path -LiteralPath $unexpected)) { throw 'Cleanup removed an unrecognized file.' }
            Remove-Item -LiteralPath $unexpected
            $clean.Invoke($workRoot, $owner)
            if ((Test-Path -LiteralPath $workDir) -or -not (Test-Path -LiteralPath (Join-Path $ordinary 'enrollment.eidcard'))) {
                throw 'Cleanup failed to isolate and remove only the interrupted workspace.'
            }
        } finally {
            Remove-Item -LiteralPath $workRoot -Recurse -Force
        }

        $assembly = [Ats.BadgeTransfer.BoundEnrollmentStorage].Assembly
        $jobType = $assembly.GetType('Ats.BadgeTransfer.EndpointProcessJob', $true)
        $methods = [Reflection.BindingFlags]'NonPublic,Instance'
        $job = [Activator]::CreateInstance($jobType, $true)
        $child = $null
        $descendant = $null
        try {
            $body = @'
$null = [Console]::ReadLine()
$child = Start-Process -FilePath (Join-Path $env:windir 'System32\ping.exe') -ArgumentList '-n 100 127.0.0.1' -PassThru
[Console]::WriteLine($child.Id)
$child.WaitForExit()
'@
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
            $options = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'),
                "-NoProfile -NonInteractive -EncodedCommand $encoded")
            $options.UseShellExecute = $false
            $options.RedirectStandardInput = $true
            $options.RedirectStandardOutput = $true
            $child = [Diagnostics.Process]::Start($options)
            $jobType.GetMethod('Attach', $methods).Invoke($job, @($child))
            $child.StandardInput.WriteLine('start')
            $line = $child.StandardOutput.ReadLineAsync()
            if (-not $line.Wait(8000) -or $line.Result -notmatch '^\d+$') { throw 'Synthetic native child did not start.' }
            $descendant = [Diagnostics.Process]::GetProcessById([int]$line.Result)
            $jobType.GetMethod('Stop', $methods).Invoke($job, @())
            if (-not $child.WaitForExit(2000) -or -not $descendant.WaitForExit(2000)) {
                throw 'Interrupted transfer process tree remained alive.'
            }
        } finally {
            $job.Dispose()
            foreach ($process in $child, $descendant) {
                if ($process) {
                    if (-not $process.HasExited) { $process.Kill() }
                    $process.Dispose()
                }
            }
        }

        $maintenance = $assembly.GetType('Ats.BadgeTransfer.RecipientKeyMaintenance')
        if (-not $maintenance) { throw 'Recipient key expiry maintenance is missing.' }
        $sweep = $maintenance.GetMethod('Sweep', [Reflection.BindingFlags]'NonPublic,Static')
        $sweepKeys = [Delegate]::CreateDelegate([Action[Microsoft.Win32.RegistryKey,Security.Cryptography.CngKeyOpenOptions,DateTimeOffset]], $sweep)
        $registryPath = 'Software\ATS-ExpiryTest-' + [guid]::NewGuid().ToString('N')
        $store = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($registryPath)
        $expired = [guid]::NewGuid().ToString('N')
        $active = [guid]::NewGuid().ToString('N')
        $orphan = [guid]::NewGuid().ToString('N')
        $prefix = 'ATS.EID.Transfer.Recipient.V1.'
        $provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
        $creation = [Security.Cryptography.CngKeyCreationParameters]::new()
        $creation.Provider = $provider
        $keyOpen = [Security.Cryptography.CngKeyOpenOptions]::None
        if ($MachineRecipientFixture) {
            $creation.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
            $keyOpen = [Security.Cryptography.CngKeyOpenOptions]::MachineKey
        }
        $now = [DateTimeOffset]::UtcNow
        try {
            foreach ($id in $expired, $active, $orphan) {
                $record = $store.CreateSubKey($id)
                try {
                    $created = if ($id -eq $active) { $now } else { $now.AddMinutes(-6) }
                    $timestamp = if ($id -eq $expired) { $created.UtcDateTime.ToString('o') } else { $created.ToString('o') }
                    $record.SetValue('CreatedUtc', $timestamp)
                } finally { $record.Dispose() }
                if ($id -ne $orphan) {
                    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,
                        $prefix + $id, $creation)
                    $key.Dispose()
                }
            }
            $sweepKeys.Invoke($store, $keyOpen, $now)
            if ([Security.Cryptography.CngKey]::Exists($prefix + $expired, $provider, $keyOpen) -or
                -not [Security.Cryptography.CngKey]::Exists($prefix + $active, $provider, $keyOpen) -or
                (($store.GetSubKeyNames() -join ',') -cne $active)) {
                throw 'The sweep failed to retire only expired recipient keys and orphan records.'
            }
        } finally {
            $store.Dispose()
            [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($registryPath, $false)
            foreach ($id in $expired, $active) {
                if ([Security.Cryptography.CngKey]::Exists($prefix + $id, $provider, $keyOpen)) {
                    $key = [Security.Cryptography.CngKey]::Open($prefix + $id, $provider, $keyOpen)
                    try { $key.Delete() } finally { $key.Dispose() }
                }
            }
        }
    } finally { $identity.Dispose() }
}
Write-Output 'Enrollment account, encrypted format, saved PIN presence, and certificate binding passed.'
