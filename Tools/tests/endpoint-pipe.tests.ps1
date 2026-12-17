$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tools = Split-Path $PSScriptRoot
Add-Type -Path @(
    (Join-Path $tools 'BadgeTransfer/EndpointPipe.cs'),
    (Join-Path $tools 'BadgeTransfer/EndpointRequest.cs'),
    (Join-Path $PSScriptRoot 'EndpointPipeFixture.cs')
) -ReferencedAssemblies 'System.dll', 'System.Core.dll', 'System.Runtime.Serialization.dll', 'System.Xml.dll'
$null = [Ats.BadgeTransfer.Tests.EndpointPipeFixture]::Run().GetAwaiter().GetResult()
$directory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('ats-badge-bridge-test-' + [guid]::NewGuid().ToString('N')))
try {
    $output = Join-Path $directory.FullName 'ats-badge-ssh-bridge.exe'
    $null = & (Join-Path $tools 'BadgeTransfer/Build-SshBridge.ps1') -OutputPath $output
    $rejected = Start-Process -FilePath $output -ArgumentList 'unexpected' -Wait -PassThru -NoNewWindow
    if ($rejected.ExitCode -ne 2) { throw 'The SSH bridge accepted caller arguments.' }
    Write-Output '64-bit SSH bridge compiled and rejected caller arguments.'
} finally { Remove-Item -LiteralPath $directory.FullName -Recurse -Force }
