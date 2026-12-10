param([Parameter(Mandatory)][string] $Tool)
$ErrorActionPreference = 'Stop'
$shell = (Get-Process -Id $PID).Path
$before = $env:WINDIR
$env:WINDIR = Join-Path ([IO.Path]::GetTempPath()) ('eid-absent-' + [guid]::NewGuid().ToString('N'))
function Assert-Refusal([string[]] $Arguments, [string] $Expected) {
    $lines = @(& $shell -NoProfile -NonInteractive -File $Tool @Arguments 2>&1)
    if ($LASTEXITCODE -ne 1 -or $lines.Count -ne 1 -or [string]$lines[0] -cne "EIDAUTH-ERROR: $Expected") {
        throw "Unexpected refusal: $($lines -join ' ')"
    }
}
try {
    Assert-Refusal -Arguments @('-ExportCard', '-User', 'sample', '-Path', 'fixture.eidcard') -Expected 'File exports require -NoPin.'
    Assert-Refusal -Arguments @('-ImportCard', '-Sealed', 'EIDSEALED1 fixture') -Expected 'Sealed imports require the protected enrollment broker.'
    Write-Output 'PASS legacy PIN export and sealed import refuse before native tool discovery'
} finally { $env:WINDIR = $before }

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Tool, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
$extract = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-CopyCertThumbprint'
}, $true)
if (!$extract) { throw 'Missing card file validator' }
. ([scriptblock]::Create($extract.Extent.Text))

$credential = [Convert]::ToBase64String([byte[]](0..35))
$encoding = [Text.UTF8Encoding]::new($false, $true)
$valid = "EIDCARD1`r`naccount=sample`r`ncredential=$credential`r`n"
if ((Get-CopyCertThumbprint ($encoding.GetBytes($valid))) -cne '101112131415161718191A1B1C1D1E1F20212223') {
    throw 'The certificate-only copy was rejected or read incorrectly'
}
foreach ($invalid in @(
    ($valid + "pin=fixture`r`n"),
    ($valid + "credential=$credential`r`n"),
    ($valid + "account=second`r`n"),
    ($valid + "`0"),
    ($valid + "unsupported=fixture`r`n")
)) {
    $rejected = $false
    try { $null = Get-CopyCertThumbprint ($encoding.GetBytes($invalid)) } catch { $rejected = $true }
    if (!$rejected) { throw 'Malformed or PIN-bearing copy accepted' }
}
Write-Output 'PASS certificate-only file validation'
