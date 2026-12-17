[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$PolicyFile,
    [Parameter(Mandatory)][string]$AuthorizedPublicKeyFile
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$station = $env:COMPUTERNAME.ToUpperInvariant()
$policy = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($PolicyFile))
$targetField = $policy.PSObject.Properties['TargetStation']
$target = if ($null -eq $targetField) { 'WIPESTATION' } else { $targetField.Value }
if ($target -cnotin 'WIPESTATION','MC03-RCVNG-STTN' -or $station -cnotin 'SHIPPINGSTATION',$target -or
    $policy.Station -cne $station -or [long]$policy.AssignmentId -lt 1) { throw 'Policy does not match this station.' }
$publicKey = ([IO.File]::ReadAllText($AuthorizedPublicKeyFile)).Trim()
if ($publicKey -cnotmatch '\Assh-ed25519 [A-Za-z0-9+/=]+ [a-z0-9-]+\z') { throw 'Invalid dedicated SSH key.' }
$service = 'AtsBadgeTransfer'
$accountName = 'atsbadgepilot'
$registry = 'HKLM:\SOFTWARE\ATS\BadgeTransfer'
$root = Join-Path $env:ProgramData 'ATS\BadgeTransfer'
$app = Join-Path $root 'app'
if ((Test-Path $root) -or (Test-Path $registry) -or
    (Get-Service -Name $service -ErrorAction SilentlyContinue) -or
    (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue)) {
    throw 'Existing pilot state needs operator reconciliation.'
}

function New-PrivateDirectory([string]$Path) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    foreach ($principal in 'S-1-5-18','S-1-5-32-544') {
        $sid = [Security.Principal.SecurityIdentifier]::new($principal)
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,'FullControl','ObjectInherit,ContainerInherit','None','Allow'))
    }
    $folder = [IO.Directory]::CreateDirectory($Path,$security)
    if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe installation directory.' }
}

function Grant-ReadExecute([string]$Path, $Sid) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($Sid,
        'ReadAndExecute','None','None','Allow'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

$files = 'Invoke-StationTransfer.ps1','Assert-TransferStorageProtected.ps1','EnvelopeFunctions.ps1','EidStationSigningKey.psm1',
    'EidTransferOffer.psm1','EidTransferJournal.psm1','ats-badge-transfer-service.exe','ats-badge-ssh-bridge.exe'
foreach ($name in $files) {
    $file = Get-Item -LiteralPath (Join-Path $PackageDirectory $name)
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unsafe endpoint package entry.'
    }
}
. (Join-Path $PackageDirectory 'Assert-TransferStorageProtected.ps1')
Assert-TransferStorageProtected
$sshd = Join-Path $env:windir 'System32\OpenSSH\sshd.exe'
$liveConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
$current = [IO.File]::ReadAllText($liveConfig)
if ($current -match '(?im)^\s*Include\s' -or $current -match '(?im)^\s*Subsystem\s+ats-badge-transfer-v1\s' -or
    $current -match '(?im)\batsbadgepilot\b') {
    throw 'Existing SSH policy needs operator review.'
}
$firstMatch = [regex]::Match($current,'(?im)^[\t ]*Match[\t ]')
if (-not $firstMatch.Success) { throw 'The existing Windows SSH match policy was not found.' }
$bridge = (Join-Path $app 'ats-badge-ssh-bridge.exe').Replace('\','/')
$authorized = (Join-Path $root 'pilot_authorized_keys').Replace('\','/')
if ($bridge.Contains(' ') -or $authorized.Contains(' ')) { throw 'Unexpected pilot SSH path.' }
$nl = [Environment]::NewLine
$scoped = [string]::Join($nl,@(
    "Subsystem ats-badge-transfer-v1 $bridge",
    "Match User $accountName",
    "    AuthorizedKeysFile $authorized",
    '    AuthenticationMethods publickey',
    '    PasswordAuthentication no',
    '    PubkeyAuthentication yes',
    '    DisableForwarding yes',
    '    PermitTTY no',
    "    ForceCommand $bridge",
    ''
))
$stagedConfig = $current.Insert($firstMatch.Index, $scoped + $nl)

New-PrivateDirectory $root
New-PrivateDirectory $app
New-PrivateDirectory (Join-Path $root 'state')
New-PrivateDirectory (Join-Path $root 'state-fixture')
foreach ($name in $files) { Copy-Item -LiteralPath (Join-Path $PackageDirectory $name) -Destination $app }
Copy-Item -LiteralPath $PolicyFile -Destination (Join-Path $app 'station-policy.json')
[IO.File]::WriteAllText($authorized, 'restrict ' + $publicKey + $nl, [Text.UTF8Encoding]::new($false))
$candidate = Join-Path $root 'sshd-candidate.conf'
[IO.File]::WriteAllText($candidate,$stagedConfig,[Text.UTF8Encoding]::new($false))
& $sshd -t -f $candidate
if ($LASTEXITCODE -ne 0) { throw 'Windows rejected the scoped SSH configuration.' }
$effective = (& $sshd -T -f $candidate -C "user=$accountName,host=$station,addr=10.10.0.162" | Out-String)
foreach ($expect in "forcecommand $bridge",'disableforwarding yes','permittty no',
    'passwordauthentication no','authenticationmethods publickey') {
    if ($effective -notmatch ('(?im)^' + [regex]::Escape($expect) + '\s*$')) {
        throw 'Effective SSH policy did not apply the restricted settings.'
    }
}

$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$secretBytes = [byte[]]::new(32)
$password = $null
try { $random.GetBytes($secretBytes) } finally { $random.Dispose() }
try {
    $password = ConvertTo-SecureString ('At1!' + [Convert]::ToBase64String($secretBytes)) -AsPlainText -Force
    $params = @{Name=$accountName;Password=$password;AccountExpires=(Get-Date).AddDays(2);UserMayNotChangePassword=$true}
    $caller = New-LocalUser @params -Description 'ATS badge pilot SSH account'
} finally {
    [Array]::Clear($secretBytes,0,$secretBytes.Length)
    if ($password) { $password.Dispose() }
}
Grant-ReadExecute $root $caller.SID
Grant-ReadExecute $app $caller.SID
Grant-ReadExecute (Join-Path $app 'ats-badge-ssh-bridge.exe') $caller.SID
Grant-ReadExecute $authorized $caller.SID

New-Item -Path $registry -Force | Out-Null
New-Item -Path "$registry\Recipient" -Force | Out-Null
New-Item -Path "$registry\RecipientFixture" -Force | Out-Null
Set-ItemProperty -Path $registry -Name SshCallerSid -Value $caller.SID.Value
Set-ItemProperty -Path $registry -Name AssignmentId -Value ([string]$policy.AssignmentId)
Set-ItemProperty -Path $registry -Name TargetStation -Value $target
foreach ($name in ($files | Where-Object { $_ -like '*.ps1' -or $_ -like '*.psm1' }) + 'station-policy.json') {
    $fingerprint = (Get-FileHash (Join-Path $app $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-ItemProperty -Path $registry -Name "SHA256-$name" -Value $fingerprint
}
$binary = Join-Path $app 'ats-badge-transfer-service.exe'
New-Service -Name $service -BinaryPathName $binary -StartupType Manual -DisplayName 'ATS Badge Transfer Pilot' | Out-Null
$descriptor = ((sc.exe sdshow $service) | Where-Object { $_ -match '^D:' }).Trim()
if ($LASTEXITCODE -ne 0 -or -not $descriptor) { throw 'Cannot read the service access policy.' }
$dacl = ($descriptor -split 'S:',2)[0]
sc.exe sdset $service ($dacl + '(A;;LC;;;' + $caller.SID.Value + ')') | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot grant the bridge service-status lookup.' }
Start-Service -Name $service
if ((Get-Service -Name $service).Status -ne 'Running') { throw 'The endpoint service did not start.' }
[pscustomobject]@{Station=$station; ServiceReady=$true; ScopedSshConfigValidated=$true} | ConvertTo-Json -Compress
