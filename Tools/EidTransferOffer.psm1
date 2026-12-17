Set-StrictMode -Version Latest

# These fields and their order define the version 1 signing format. The source
# supplies the first eight independently from its approved mapping and attempt.
$script:OfferFields = [ordered]@{
    attempt_id = '[0-9a-f]{32}'
    nonce = '[0-9a-f]{64}'
    source_id = '[A-Z0-9][A-Z0-9-]{0,63}'
    target_id = '[A-Z0-9][A-Z0-9-]{0,63}'
    assignment_id = '[1-9][0-9]{0,9}'
    source_sid = 'S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}'
    target_sid = 'S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}'
    badge_sha256 = '[0-9a-f]{64}'
    issued_utc = '[1-9][0-9]{0,10}'
    expires_utc = '[1-9][0-9]{0,10}'
    encryption_key_sha256 = '[0-9a-f]{64}'
}
$script:ContextFields = @($script:OfferFields.Keys | Select-Object -First 8)
$script:OfferDomain = 'EID-TARGET-TRANSFER-OFFER-V1'

function Get-EidTransferOfferSigningBytes {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Offer)

    if ($Offer.Count -ne $script:OfferFields.Count) { throw 'Unexpected transfer offer fields.' }
    $lines = @($script:OfferDomain)
    foreach ($field in $script:OfferFields.Keys) {
        if ($Offer.Keys -cnotcontains $field) { throw 'Unexpected transfer offer fields.' }
        $value = $Offer[$field]
        if ($value -isnot [string] -or $value.Length -gt 128 -or
            $value -cnotmatch ('\A' + $script:OfferFields[$field] + '\z')) {
            throw "Invalid transfer offer field: $field."
        }
        $lines += "$field=$value"
    }
    return ,([Text.Encoding]::ASCII.GetBytes(($lines -join "`n") + "`n"))
}

function Get-TransferEncryptionKeyHash([string]$KeyText) {
    # Version 1 permits only the exact RSA-3072 public BCRYPT blob emitted by
    # the Windows recipient. Validate the full form before trusting its hash.
    if ($KeyText -cnotmatch '\AEIDTKEY1:([A-Za-z0-9+/]{548})\z') {
        throw 'Invalid transfer encryption key encoding.'
    }
    $blob = [Convert]::FromBase64String($Matches[1])
    $headerAndExponent = '52-53-41-31-00-0C-00-00-03-00-00-00-80-01-00-00-00-00-00-00-00-00-00-00-01-00-01'
    if ([BitConverter]::ToString($blob, 0, 27) -cne $headerAndExponent -or
        $blob[27] -lt 128 -or ($blob[410] -band 1) -ne 1) {
        throw 'Invalid RSA transfer encryption public key.'
    }
    return (Get-Sha256Hex $blob)
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha256.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $sha256.Dispose() }
}

function Get-TransferSignatureSize([Security.Cryptography.AsymmetricAlgorithm]$Key) {
    if ($Key -is [Security.Cryptography.RSA] -and $Key.KeySize -in 3072, 4096) {
        return ($Key.KeySize / 8)
    }
    if ($Key -is [Security.Cryptography.ECDsa] -and $Key.KeySize -eq 256) {
        $curve = $Key.ExportParameters($false).Curve
        # .NET Framework's Windows provider reports nistP256 without a numeric OID.
        if ($curve.IsNamed -and ($curve.Oid.Value -ceq '1.2.840.10045.3.1.7' -or
            (-not $curve.Oid.Value -and $curve.Oid.FriendlyName -ceq 'nistP256'))) { return 64 }
    }
    throw 'Unsupported transfer signing key.'
}

function New-TransferSignature([byte[]]$Bytes, [Security.Cryptography.AsymmetricAlgorithm]$Key) {
    $signatureSize = Get-TransferSignatureSize $Key
    $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
    $signature = if ($Key -is [Security.Cryptography.RSA]) {
        ,$Key.SignData($Bytes, $hash, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } else {
        ,$Key.SignData($Bytes, $hash)
    }
    if ($signature.Length -ne $signatureSize) { throw 'Unexpected transfer signature format.' }
    return [Convert]::ToBase64String($signature)
}

function Assert-TransferSignature([byte[]]$Bytes, [string]$Signature, [Security.Cryptography.AsymmetricAlgorithm]$PinnedKey) {
    $expectedSize = Get-TransferSignatureSize $PinnedKey
    if ($Signature.Length -gt 684 -or $Signature -cnotmatch '\A[A-Za-z0-9+/]+={0,2}\z') {
        throw 'Invalid transfer signature encoding.'
    }
    $decoded = [Convert]::FromBase64String($Signature)
    if ($decoded.Length -ne $expectedSize -or [Convert]::ToBase64String($decoded) -cne $Signature) {
        throw 'Unexpected transfer signature format.'
    }
    $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
    $valid = if ($PinnedKey -is [Security.Cryptography.RSA]) {
        $PinnedKey.VerifyData($Bytes, $decoded, $hash, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } else {
        $PinnedKey.VerifyData($Bytes, $decoded, $hash)
    }
    if (-not $valid) { throw 'Transfer signature does not match the pinned signer.' }
}

function Assert-TransferOfferLifetime($Offer, [DateTimeOffset]$Now) {
    $issued = [long]$Offer.issued_utc
    $expires = [long]$Offer.expires_utc
    $utcSeconds = $Now.ToUnixTimeSeconds()
    if ($issued -gt ($utcSeconds + 30) -or $expires -le $utcSeconds -or
        $expires -le $issued -or ($expires - $issued) -gt 300) {
        throw 'Transfer offer is outside its validity window.'
    }
}

function New-EidSignedTransferOffer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ApprovedContext,
        [Parameter(Mandatory)][string]$TransferKey,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$LocalSigningKey,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )

    if ($ApprovedContext.Count -ne $script:ContextFields.Count) { throw 'Missing approved attempt context.' }
    $offer = [ordered]@{}
    foreach ($field in $script:ContextFields) {
        if ($ApprovedContext.Keys -cnotcontains $field) { throw 'Missing approved attempt context.' }
        $offer[$field] = $ApprovedContext[$field]
    }
    if ($offer.source_id -ceq $offer.target_id) { throw 'Transfer peers must be different stations.' }
    $utcSeconds = $Now.ToUnixTimeSeconds()
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    $offer.issued_utc = $utcSeconds.ToString($invariant)
    $offer.expires_utc = ($utcSeconds + 300).ToString($invariant)
    $offer.encryption_key_sha256 = Get-TransferEncryptionKeyHash $TransferKey
    [pscustomobject]@{
        Offer = $offer
        Signature = New-TransferSignature (Get-EidTransferOfferSigningBytes $offer) $LocalSigningKey
        TransferKey = $TransferKey
    }
}

function Confirm-EidTransferOffer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Offer,
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][string]$TransferKey,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ExpectedContext,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedTargetSigningKey,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )

    $signingBytes = Get-EidTransferOfferSigningBytes $Offer
    if ($ExpectedContext.Count -ne $script:ContextFields.Count) { throw 'Missing trusted attempt context.' }
    foreach ($field in $script:ContextFields) {
        if ($ExpectedContext.Keys -cnotcontains $field -or $ExpectedContext[$field] -isnot [string] -or
            $ExpectedContext[$field] -cne $Offer[$field]) {
            throw "Transfer offer does not match the approved $field."
        }
    }
    if ($Offer.source_id -ceq $Offer.target_id) { throw 'Transfer peers must be different stations.' }

    Assert-TransferOfferLifetime $Offer $Now
    if ($TransferKey.Length -ne 557 -or
        (Get-TransferEncryptionKeyHash $TransferKey) -cne $Offer.encryption_key_sha256) {
        throw 'Transfer offer does not match the recipient encryption key.'
    }

    Assert-TransferSignature $signingBytes $Signature $PinnedTargetSigningKey
    return $TransferKey
}

function Get-EnvelopeSha256([byte[]]$Sealed) {
    if ($Sealed.Length -eq 0 -or $Sealed.Length -gt 262144) { throw 'Invalid sealed envelope length.' }
    return (Get-Sha256Hex $Sealed)
}

function Get-TransferProofBytes([string]$Domain, [byte[]]$OfferBytes, [string]$EnvelopeSha256) {
    if ($EnvelopeSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid sealed envelope digest.' }
    $offerSha256 = Get-Sha256Hex $OfferBytes
    return ,([Text.Encoding]::ASCII.GetBytes("$Domain`noffer_sha256=$offerSha256`nenvelope_sha256=$EnvelopeSha256`n"))
}

function New-EidTransferEnvelopeSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$VerifiedOffer,
        [Parameter(Mandatory)][byte[]]$Sealed,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$LocalSourceSigningKey,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $offerBytes = Get-EidTransferOfferSigningBytes $VerifiedOffer
    Assert-TransferOfferLifetime $VerifiedOffer $Now
    $proof = Get-TransferProofBytes 'EID-SOURCE-ENVELOPE-V1' $offerBytes (Get-EnvelopeSha256 $Sealed)
    return (New-TransferSignature $proof $LocalSourceSigningKey)
}

function Confirm-EidTransferEnvelope {
    [CmdletBinding()]
    param(
        # Read the offer from the destination's pending-attempt record.
        [Parameter(Mandatory)][System.Collections.IDictionary]$PendingOffer,
        [Parameter(Mandatory)][byte[]]$Sealed,
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedSourceSigningKey,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $offerBytes = Get-EidTransferOfferSigningBytes $PendingOffer
    Assert-TransferOfferLifetime $PendingOffer $Now
    $envelopeSha256 = Get-EnvelopeSha256 $Sealed
    $proof = Get-TransferProofBytes 'EID-SOURCE-ENVELOPE-V1' $offerBytes $envelopeSha256
    Assert-TransferSignature $proof $Signature $PinnedSourceSigningKey
    return $envelopeSha256
}

function Invoke-EidVerifiedTransferSeal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Offer,
        [Parameter(Mandatory)][string]$OfferSignature,
        [Parameter(Mandatory)][string]$TransferKey,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ExpectedContext,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedTargetSigningKey,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$LocalSourceSigningKey,
        [Parameter(Mandatory)][scriptblock]$SealEnrollment,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $ErrorActionPreference = 'Stop'
    $null = Get-TransferSignatureSize $LocalSourceSigningKey
    $snapshot = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    foreach ($entry in $Offer.GetEnumerator()) { $snapshot.Add($entry.Key, $entry.Value) }
    $verifiedKey = Confirm-EidTransferOffer $snapshot $OfferSignature $TransferKey $ExpectedContext $PinnedTargetSigningKey -Now $Now
    $sealed = & $SealEnrollment $verifiedKey
    if ($sealed -isnot [byte[]]) { throw 'The enrollment sealer must return exactly one byte array.' }
    $ciphertext = $sealed.Clone()
    [pscustomobject]@{
        Sealed = $ciphertext
        Signature = New-EidTransferEnvelopeSignature $snapshot $ciphertext $LocalSourceSigningKey -Now $Now
    }
}

function Invoke-EidVerifiedTransferOpen {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$PendingOffer,
        [Parameter(Mandatory)][byte[]]$Sealed,
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedSourceSigningKey,
        [Parameter(Mandatory)][scriptblock]$OpenEnrollment,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $ErrorActionPreference = 'Stop'
    if ($Sealed.Length -gt 262144) { throw 'Invalid sealed envelope length.' }
    $ciphertext = $Sealed.Clone()
    $envelopeSha256 = Confirm-EidTransferEnvelope $PendingOffer $ciphertext $Signature $PinnedSourceSigningKey -Now $Now
    & $OpenEnrollment $ciphertext | Out-Null
    return $envelopeSha256
}

function New-EidTransferAcknowledgement {
    [CmdletBinding()]
    param(
        # The destination supplies its completed import record only after the write succeeds.
        [Parameter(Mandatory)][System.Collections.IDictionary]$CompletedOffer,
        [Parameter(Mandatory)][string]$EnvelopeSha256,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$LocalTargetSigningKey
    )
    $proof = Get-TransferProofBytes 'EID-DESTINATION-IMPORT-ACK-V1' (Get-EidTransferOfferSigningBytes $CompletedOffer) $EnvelopeSha256
    return (New-TransferSignature $proof $LocalTargetSigningKey)
}

function Confirm-EidTransferAcknowledgement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ExpectedOffer,
        [Parameter(Mandatory)][string]$EnvelopeSha256,
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedTargetSigningKey
    )
    # Completed results can be reconciled after the offer's expiry.
    $proof = Get-TransferProofBytes 'EID-DESTINATION-IMPORT-ACK-V1' (Get-EidTransferOfferSigningBytes $ExpectedOffer) $EnvelopeSha256
    Assert-TransferSignature $proof $Signature $PinnedTargetSigningKey
}

Export-ModuleMember -Function Get-EidTransferOfferSigningBytes, New-EidSignedTransferOffer, Confirm-EidTransferOffer,
    New-EidTransferEnvelopeSignature, Confirm-EidTransferEnvelope, Invoke-EidVerifiedTransferSeal,
    Invoke-EidVerifiedTransferOpen, New-EidTransferAcknowledgement, Confirm-EidTransferAcknowledgement
