$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

# SYSTEM service invokes this fixed file after checking its package hash. The
# pipe caller controls only a single framed request and never supplies paths.
$null = [Reflection.Assembly]::LoadFrom((Join-Path $PSScriptRoot 'ats-badge-transfer-service.exe'))
Import-Module (Join-Path $PSScriptRoot 'EidStationSigningKey.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'EidTransferOffer.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'EidTransferJournal.psm1') -Force
. (Join-Path $PSScriptRoot 'EnvelopeFunctions.ps1')
. (Join-Path $PSScriptRoot 'Assert-TransferStorageProtected.ps1')

$inputStream = [Console]::OpenStandardInput()
$outputStream = [Console]::OpenStandardOutput()
$stateDir = Join-Path $env:ProgramData 'ATS\BadgeTransfer\state'
$recipientStore = 'HKLM:\SOFTWARE\ATS\BadgeTransfer\Recipient'
$cryptoProvider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$MaxKeyAgeMinutes = 5
$strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
$cancel = [Threading.CancellationToken]::None

function ConvertTo-PlainMap($Object) {
    $result = [ordered]@{}
    foreach ($property in $Object.PSObject.Properties) { $result.Add($property.Name, $property.Value) }
    return $result
}

function Encode-WireObject($Value) {
    return [Convert]::ToBase64String($strictUtf8.GetBytes(($Value | ConvertTo-Json -Depth 6 -Compress)))
}

function Decode-WireObject([string]$Value, [string[]]$ExpectedNames) {
    $object = ConvertTo-PlainMap (ConvertFrom-Json -InputObject ($strictUtf8.GetString([Convert]::FromBase64String($Value))))
    if ($object.Count -ne $ExpectedNames.Count) { throw 'Invalid signed transfer object fields.' }
    foreach ($name in $ExpectedNames) {
        if ($object.Keys -cnotcontains $name) { throw 'Invalid signed transfer object fields.' }
    }
    return $object
}

function ConvertFrom-HexDigest([string]$Hex) {
    if ($Hex -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid badge certificate pin.' }
    $bytes = [byte[]]::new(32)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
    return ,$bytes
}

function Get-AttemptContext([string]$Id, [string]$Nonce) {
    return @{
        attempt_id = $Id
        nonce = $Nonce
        source_id = 'SHIPPINGSTATION'
        target_id = $targetStation
        assignment_id = $policy.AssignmentId.ToString([Globalization.CultureInfo]::InvariantCulture)
        source_sid = [string]$policy.Source.Sid
        target_sid = [string]$policy.Target.Sid
        badge_sha256 = [string]$policy.BadgeSha256
    }
}

function Read-SourceAttempt {
    $path = Join-Path $stateDir 'source-attempt.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $file = Get-Item -LiteralPath $path
    if ($file.Length -gt 2048 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid source attempt store.'
    }
    return (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path)))
}

function Save-SourceAttempt($Record) {
    $path = Join-Path $stateDir 'source-attempt.json'
    $temp = Join-Path $stateDir ('.source-attempt-' + [guid]::NewGuid().ToString('N'))
    try {
        $bytes = $strictUtf8.GetBytes(($Record | ConvertTo-Json -Depth 3 -Compress))
        $file = [IO.File]::Open($temp, 'CreateNew', 'Write', 'None')
        try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp, $path, [NullString]::Value) }
        else { [IO.File]::Move($temp, $path) }
    } finally { [IO.File]::Delete($temp) }
}

function Get-RecipientKeyName([string]$Id) {
    if ($Id -cnotmatch '\A[0-9a-f]{32}\z') { throw 'Invalid recipient key ID.' }
    return 'ATS.EID.Transfer.Recipient.V1.' + $Id
}

function Open-TransferKey {
    return [Security.Cryptography.CngKey]::Open((Get-RecipientKeyName $request.AttemptId), $cryptoProvider,
        [Security.Cryptography.CngKeyOpenOptions]::MachineKey)
}

function Remove-Recipient([string]$Id) {
    $name = Get-RecipientKeyName $Id
    $machine = [Security.Cryptography.CngKeyOpenOptions]::MachineKey
    if ([Security.Cryptography.CngKey]::Exists($name, $cryptoProvider, $machine)) {
        $key = [Security.Cryptography.CngKey]::Open($name, $cryptoProvider, $machine)
        try { $key.Delete() } finally { $key.Dispose() }
    }
    $reg = Join-Path $recipientStore $Id
    if (Test-Path -LiteralPath $reg) { Remove-Item -LiteralPath $reg -Force }
}

function New-RecipientOffer($Context, $SigningKey) {
    $parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $parameters.Provider = $cryptoProvider
    $parameters.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Decryption
    $parameters.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',
        [BitConverter]::GetBytes([int]3072), [Security.Cryptography.CngPropertyOptions]::None))
    $name = Get-RecipientKeyName $Context.attempt_id
    $reg = Join-Path $recipientStore $Context.attempt_id
    $machine = [Security.Cryptography.CngKeyOpenOptions]::MachineKey
    if ((Test-Path -LiteralPath $reg) -or [Security.Cryptography.CngKey]::Exists($name, $cryptoProvider, $machine)) {
        throw 'The recipient identity already exists.'
    }
    $issuedAt = [DateTimeOffset]::FromUnixTimeSeconds([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    $record = New-Item -Path $reg
    $key = $null
    try {
        # Record the retirement deadline before creating a persistent CNG key.
        $record.SetValue('CreatedUtc', $issuedAt.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture))
        $record.Flush()
        $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa, $name, $parameters)
        $blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPublicBlob)
        $record.SetValue('Fingerprint', (Get-KeyFingerprint $blob))
        $record.Flush()
        $issued = New-EidSignedTransferOffer $Context ('EIDTKEY1:' + [Convert]::ToBase64String($blob)) $SigningKey -Now $issuedAt
        Register-EidTransferAttempt $stateDir $issued.Offer
        return @{ offer = Encode-WireObject $issued }
    } catch {
        if ($null -ne $key) { $key.Dispose() }
        Remove-Recipient $Context.attempt_id
        throw
    } finally {
        if ($null -ne $key) { $key.Dispose() }
        $record.Dispose()
    }
}

function Proof-Digest([byte[]]$Bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $algorithm.Dispose() }
}

function Invoke-ApprovedOperation($Request) {
    if ($Request.Operation -cin 'readiness','begin','issue_offer','seal','import') {
        Assert-TransferStorageProtected
    }
    switch -CaseSensitive ($Request.Operation) {
        'readiness' {
            $ready = [Ats.BadgeTransfer.BoundEnrollmentStorage]::HasUsableEnrollmentAsync(
                $policy.Source.Account, $policy.Source.Sid, $cancel).GetAwaiter().GetResult()
            return @{ ready = $ready }
        }
        'begin' {
            $attempt = Read-SourceAttempt
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if ($null -ne $attempt -and $attempt.Expiry -gt $now) {
                if ($attempt.Id -cne $Request.AttemptId -or $attempt.State -cne 'pending') {
                    throw 'The source already has an active transfer.'
                }
                return @{ nonce = $attempt.Nonce }
            }
            $random = [Security.Cryptography.RandomNumberGenerator]::Create()
            $nonce = [byte[]]::new(32)
            try { $random.GetBytes($nonce) } finally { $random.Dispose() }
            $hex = [BitConverter]::ToString($nonce).Replace('-', '').ToLowerInvariant()
            Save-SourceAttempt @{ Id = $Request.AttemptId; Nonce = $hex; Expiry = $now + 300; State = 'pending' }
            return @{ nonce = $hex }
        }
        'issue_offer' {
            [Ats.BadgeTransfer.BoundEnrollmentStorage]::RequireLocalAccount($policy.Target.Account, $policy.Target.Sid)
            return (New-RecipientOffer (Get-AttemptContext $Request.AttemptId $Request.Nonce) $localSigner)
        }
        'seal' {
            $attempt = Read-SourceAttempt
            if ($null -eq $attempt -or $attempt.Id -cne $Request.AttemptId -or $attempt.State -cne 'pending' -or
                $attempt.Expiry -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) {
                throw 'The source has no matching pending transfer.'
            }
            $wire = Decode-WireObject $Request.Offer @('Offer', 'Signature', 'TransferKey')
            $offer = ConvertTo-PlainMap $wire.Offer
            $context = Get-AttemptContext $Request.AttemptId $attempt.Nonce
            $seal = Invoke-EidVerifiedTransferSeal $offer $wire.Signature $wire.TransferKey $context $peerSigner $localSigner {
                param($VerifiedKey)
                $attempt.State = 'sealing'
                Save-SourceAttempt $attempt
                $sealer = [Ats.BadgeTransfer.EnrollmentSealer]{
                    param([byte[]]$Copy)
                    return ,($strictUtf8.GetBytes((Protect-CardCopy $Copy $VerifiedKey)))
                }
                return ,([Ats.BadgeTransfer.BoundEnrollmentStorage]::Seal($policy.Source.Account, $policy.Source.Sid,
                    $certificateHash, $sealer, $cancel))
            }
            return @{
                envelope = Encode-WireObject @{ Sealed = [Convert]::ToBase64String($seal.Sealed); Signature = $seal.Signature }
                envelope_sha256 = Proof-Digest $seal.Sealed
            }
        }
        'import' {
            $wire = Decode-WireObject $Request.Envelope @('Sealed', 'Signature')
            $ciphertext = [Convert]::FromBase64String([string]$wire.Sealed)
            $script:TransferKeyReg = Join-Path $recipientStore $Request.AttemptId
            $binding = Get-AttemptContext $Request.AttemptId ''
            $binding.Remove('nonce')
            $receipt = Invoke-EidJournaledTransferImport $stateDir $Request.AttemptId $ciphertext $wire.Signature $peerSigner $localSigner {
                param([byte[]]$VerifiedCiphertext)
                $plain = Unprotect-CardCopy ($strictUtf8.GetString($VerifiedCiphertext))
                try {
                    [Ats.BadgeTransfer.BoundEnrollmentStorage]::InstallAsync($plain, $policy.Source.Account,
                        $policy.Target.Account, $policy.Target.Sid, $certificateHash, $cancel).GetAwaiter().GetResult()
                    Remove-Recipient $Request.AttemptId
                } finally { [Array]::Clear($plain, 0, $plain.Length) }
            } -ExpectedBinding $binding
            return @{ state = 'completed'; envelope_sha256 = $receipt.EnvelopeSha256; acknowledgement = $receipt.Signature }
        }
        'receipt' {
            $receipt = Get-EidTransferReceipt $stateDir $Request.AttemptId
            return @{ state = 'completed'; envelope_sha256 = $receipt.EnvelopeSha256; acknowledgement = $receipt.Signature }
        }
    }
    throw 'Unknown local badge operation.'
}

$localSigner = $null
$peerSigner = $null
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { if (-not $identity.IsSystem) { throw 'The local service identity is required.' } }
    finally { $identity.Dispose() }
    $policy = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'station-policy.json')))
    $station = $env:COMPUTERNAME.ToUpperInvariant()
    $targetField = $policy.PSObject.Properties['TargetStation']
    $targetStation = if ($null -eq $targetField) { 'WIPESTATION' } else { $targetField.Value }
    if (-not [Ats.BadgeTransfer.EndpointRequest]::IsSupportedTarget($targetStation)) { throw 'Target station is not supported.' }
    $expiry = [DateTimeOffset]::ParseExact($policy.ApprovedUntilUtc, 'o', [Globalization.CultureInfo]::InvariantCulture)
    if ($policy.Station -cne $station -or $expiry -le [DateTimeOffset]::UtcNow) { throw 'Station approval is missing or expired.' }
    $certificateHash = ConvertFrom-HexDigest $policy.BadgeSha256
    $request = [Ats.BadgeTransfer.EndpointRequest]::Parse(
        [Ats.BadgeTransfer.TransferFrame]::ReadAsync($inputStream, $cancel).GetAwaiter().GetResult(),
        $station, [long]$policy.AssignmentId, $targetStation)
    $local = if ($station -ceq 'SHIPPINGSTATION') { $policy.Source } else { $policy.Target }
    $peer = if ($station -ceq 'SHIPPINGSTATION') { $policy.Target } else { $policy.Source }
    $localSigner = Open-EidStationSigningKey $station $local.KeyId $local.SignerSha256
    $peerSigner = Import-EidStationSigningPin $peer.PublicKey $peer.SignerSha256
    $reply = Invoke-ApprovedOperation $request
    $bytes = $strictUtf8.GetBytes(($reply | ConvertTo-Json -Depth 5 -Compress))
    $null = [Ats.BadgeTransfer.TransferFrame]::WriteAsync($outputStream, $bytes, $cancel).GetAwaiter().GetResult()
} finally {
    if ($null -ne $peerSigner) { $peerSigner.Dispose() }
    if ($null -ne $localSigner) { $localSigner.Dispose() }
    $inputStream.Dispose()
    $outputStream.Dispose()
}
