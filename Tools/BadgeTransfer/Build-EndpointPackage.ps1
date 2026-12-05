[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Provide a new staging directory.' }
$tools = Split-Path $PSScriptRoot
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'The 64-bit Windows C# compiler is required.' }
$null = New-Item -ItemType Directory -Path $output

$sources = @('EndpointService.cs','EndpointProcessJob.cs','EndpointPipe.cs','EndpointRequest.cs',
    'BoundEnrollmentStorage.cs','EnrollmentCopy.cs','RecipientKeyMaintenance.cs') |
    ForEach-Object { Join-Path $PSScriptRoot $_ }
$service = Join-Path $output 'ats-badge-transfer-service.exe'
$references = '/reference:System.ServiceProcess.dll','/reference:System.Runtime.Serialization.dll','/reference:System.Xml.dll'
& $compiler /nologo /target:exe /platform:x64 /optimize+ /warnaserror+ "/out:$service" $references $sources
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $service -PathType Leaf)) { throw 'Service compilation failed.' }
$null = & (Join-Path $PSScriptRoot 'Build-SshBridge.ps1') -OutputPath (Join-Path $output 'ats-badge-ssh-bridge.exe')

foreach ($name in 'EidStationSigningKey.psm1','EidTransferOffer.psm1','EidTransferJournal.psm1') {
    Copy-Item -LiteralPath (Join-Path $tools $name) -Destination $output
}
foreach ($name in 'Invoke-StationTransfer.ps1','Assert-TransferStorageProtected.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $output
}

# Reuse the reviewed v0.4.1 crypto implementation. Extract only its three
# functions at build time; the service never executes the legacy admin CLI.
$tokens = $null
$errors = $null
$adminScript = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $tools 'eid-autologon-pin.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Cannot parse the existing encryption code.' }
$functions = foreach ($name in 'Get-KeyFingerprint','Protect-CardCopy','Unprotect-CardCopy') {
    $definitions = @($adminScript.FindAll({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false))
    if ($definitions.Count -ne 1) { throw "Expected exactly one function named $name." }
    $definitions[0].Extent.Text
}
[IO.File]::WriteAllText((Join-Path $output 'EnvelopeFunctions.ps1'), ($functions -join "`r`n`r`n"))

$handlerTokens = $null
$handlerErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $output 'Invoke-StationTransfer.ps1'), [ref]$handlerTokens, [ref]$handlerErrors)
if ($handlerErrors.Count -ne 0) { throw ('Invalid endpoint handler: ' + ($handlerErrors[0].Message)) }
Get-ChildItem -LiteralPath $output -File | Get-FileHash -Algorithm SHA256
