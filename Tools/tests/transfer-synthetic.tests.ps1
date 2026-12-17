$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tools = Split-Path $PSScriptRoot
Import-Module (Join-Path $tools 'EidTransferOffer.psm1') -Force
Import-Module (Join-Path $tools 'EidTransferJournal.psm1') -Force

# Use the existing v0.4.1 envelope implementation without running its
# enrollment commands. No card, account password, or saved PIN is accessed.
$tokens = $null
$errors = $null
$script = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $tools 'eid-autologon-pin.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Could not parse the v0.4.1 transfer script.' }
foreach ($name in 'Get-KeyFingerprint', 'Protect-CardCopy', 'Unprotect-CardCopy') {
    $nodes = @($script.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false))
    if ($nodes.Count -ne 1) { throw "Expected exactly one $name function." }
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}

$testId = 'ATS-Synthetic-' + [guid]::NewGuid().ToString('N')
$directory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) $testId)
$TransferKeyReg = 'synthetic-fixture'
$MaxKeyAgeMinutes = 5
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
$parameters.Provider = $provider
$parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
$parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Decryption
$parameters.Parameters.Add([Security.Cryptography.CngProperty]::new(
    'Length', [BitConverter]::GetBytes([int]3072), [Security.Cryptography.CngPropertyOptions]::None))
function Open-TransferKey {
    return $recipientKey
}
function Get-ItemProperty {
    param([string]$Path)
    if ($Path -cne $TransferKeyReg) { throw 'Unexpected fixture registry path.' }
    return $fixtureKeyRecord
}

$recipientKey = $null
$source = $null
$target = $null
$sourcePin = $null
$targetPin = $null
try {
    $recipientKey = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa, [NullString]::Value, $parameters)
    $blob = $recipientKey.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPublicBlob)
    $transferKey = 'EIDTKEY1:' + [Convert]::ToBase64String($blob)
    $fixtureKeyRecord = [pscustomobject]@{
        CreatedUtc = [DateTime]::UtcNow.ToString('o')
        Fingerprint = Get-KeyFingerprint $blob
    }
    $source = [Security.Cryptography.ECDsaCng]::new(256)
    $target = [Security.Cryptography.ECDsaCng]::new(256)
    $sourcePin = [Security.Cryptography.ECDsaCng]::new(256)
    $targetPin = [Security.Cryptography.ECDsaCng]::new(256)
    $sourcePin.ImportParameters($source.ExportParameters($false))
    $targetPin.ImportParameters($target.ExportParameters($false))
    $context = @{
        attempt_id = ([guid]::NewGuid().ToString('N'))
        nonce = '2b' * 32
        source_id = 'SHIPPINGSTATION'
        target_id = 'WIPESTATION'
        assignment_id = '100'
        source_sid = 'S-1-5-21-100-200-300-1001'
        target_sid = 'S-1-5-21-200-300-400-1001'
        badge_sha256 = '3c' * 32
    }
    $offer = New-EidSignedTransferOffer $context $transferKey $target
    Register-EidTransferAttempt $directory.FullName $offer.Offer
    $payload = 'ATS synthetic enrollment fixture'
    $ciphertext = Invoke-EidVerifiedTransferSeal $offer.Offer $offer.Signature $offer.TransferKey $context $targetPin $source {
        param($key)
        $plain = [Text.Encoding]::ASCII.GetBytes($payload)
        try { return ,([Text.Encoding]::ASCII.GetBytes((Protect-CardCopy $plain $key))) }
        finally { [Array]::Clear($plain, 0, $plain.Length) }
    }
    $calls = [System.Collections.Generic.List[string]]::new()
    $receipt = Invoke-EidJournaledTransferImport $directory.FullName $context.attempt_id $ciphertext.Sealed $ciphertext.Signature $sourcePin $target {
        param($cipher)
        $plain = Unprotect-CardCopy ([Text.Encoding]::ASCII.GetString($cipher))
        try {
            if ([Text.Encoding]::ASCII.GetString($plain) -cne $payload) { throw 'Synthetic payload differs.' }
            $calls.Add('imported')
        } finally { [Array]::Clear($plain, 0, $plain.Length) }
    }
    if ($calls.Count -ne 1) { throw 'Expected exactly one synthetic import.' }
    Confirm-EidTransferAcknowledgement $offer.Offer $receipt.EnvelopeSha256 $receipt.Signature $targetPin
    Write-Output 'Windows encrypted synthetic transfer and signed receipt passed.'
} finally {
    foreach ($key in $source, $target, $sourcePin, $targetPin) {
        if ($null -ne $key) { $key.Dispose() }
    }
    if ($null -ne $recipientKey) { $recipientKey.Dispose() }
    Remove-Item -LiteralPath $directory.FullName -Recurse -Force
}
