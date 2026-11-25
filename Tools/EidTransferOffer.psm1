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
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha256.ComputeHash($blob)).Replace('-', '').ToLowerInvariant()
    } finally { $sha256.Dispose() }
}

function New-EidSignedTransferOffer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ApprovedContext,
        [Parameter(Mandatory)][string]$TransferKey,
        [Parameter(Mandatory)][Security.Cryptography.RSA]$LocalSigningKey,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )

    if ($ApprovedContext.Count -ne $script:ContextFields.Count) { throw 'Missing approved attempt context.' }
    if ($LocalSigningKey.KeySize -notin 3072, 4096) { throw 'Invalid destination signing key size.' }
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
    $signature = $LocalSigningKey.SignData((Get-EidTransferOfferSigningBytes $offer),
        [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    [pscustomobject]@{
        Offer = $offer
        Signature = [Convert]::ToBase64String($signature)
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
        [Parameter(Mandatory)][Security.Cryptography.RSA]$PinnedTargetSigningKey,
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

    $issued = [long]$Offer.issued_utc
    $expires = [long]$Offer.expires_utc
    $utcSeconds = $Now.ToUnixTimeSeconds()
    if ($issued -gt ($utcSeconds + 30) -or $expires -le $utcSeconds -or
        $expires -le $issued -or ($expires - $issued) -gt 300) {
        throw 'Transfer offer is outside its validity window.'
    }
    if ($TransferKey.Length -ne 557 -or
        (Get-TransferEncryptionKeyHash $TransferKey) -cne $Offer.encryption_key_sha256) {
        throw 'Transfer offer does not match the recipient encryption key.'
    }

    if ($PinnedTargetSigningKey.KeySize -notin 3072, 4096 -or
        $Signature.Length -gt 684 -or $Signature -cnotmatch '\A[A-Za-z0-9+/]+={0,2}\z') {
        throw 'Invalid transfer offer signature encoding or signing key.'
    }
    $signatureBytes = [Convert]::FromBase64String($Signature)
    if ($signatureBytes.Length -ne ($PinnedTargetSigningKey.KeySize / 8) -or
        [Convert]::ToBase64String($signatureBytes) -cne $Signature -or
        -not $PinnedTargetSigningKey.VerifyData($signingBytes, $signatureBytes,
            [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
        throw 'Transfer offer signature does not match the pinned destination signer.'
    }
    return $TransferKey
}

Export-ModuleMember -Function Get-EidTransferOfferSigningBytes, New-EidSignedTransferOffer, Confirm-EidTransferOffer
