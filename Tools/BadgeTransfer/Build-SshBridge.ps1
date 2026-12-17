[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputPath)

$ErrorActionPreference = 'Stop'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($output) -ine '.exe' -or (Test-Path -LiteralPath $output)) {
    throw 'Provide a new .exe path for the SSH bridge.'
}
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The 64-bit .NET Framework C# compiler is required.'
}
$sources = (Join-Path $PSScriptRoot 'EndpointPipe.cs'), (Join-Path $PSScriptRoot 'SshBridge.cs')
& $compiler /nologo /target:exe /platform:x64 /optimize+ /warnaserror+ "/out:$output" $sources
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $output -PathType Leaf)) {
    throw 'SSH bridge compilation failed.'
}
Get-Item -LiteralPath $output
