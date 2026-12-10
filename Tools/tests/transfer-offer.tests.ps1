$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidTransferOffer.psm1') -Force

function Assert-Rejected([string]$Name, [scriptblock]$Check) {
    try { & $Check | Out-Null } catch { return }
    throw "$Name was accepted"
}

function New-TestKeyText([byte]$Seed) {
    # Public BCRYPT_RSAPUBLIC_BLOB: RSA1, 3072 bits, 3-byte exponent, 384-byte modulus.
    $header = [byte[]](82, 83, 65, 49, 0, 12, 0, 0, 3, 0, 0, 0, 128, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    $modulus = [byte[]]::new(384)
    $modulus[0] = 128
    $modulus[1] = $Seed
    $modulus[383] = 1
    return 'EIDTKEY1:' + [Convert]::ToBase64String([byte[]]($header + @(1, 0, 1) + $modulus))
}

function Sign-TestOffer($Offer, [Security.Cryptography.RSA]$Signer) {
    $bytes = Get-EidTransferOfferSigningBytes $Offer
    return [Convert]::ToBase64String($Signer.SignData(
        $bytes, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1))
}

function New-TestSigner {
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        return [Security.Cryptography.RSACng]::new(3072)
    }
    $key = [Security.Cryptography.RSA]::Create()
    $key.KeySize = 3072
    return $key
}

$now = [DateTimeOffset]::Parse('2026-11-25T18:50:00Z')
$policy = @{
    attempt_id = '1a' * 16
    nonce = '2b' * 32
    source_id = 'MC03-RCVNG-STTN'
    target_id = 'RUGGEDPC'
    assignment_id = '100'
    source_sid = 'S-1-5-21-100-200-300-1001'
    target_sid = 'S-1-5-21-200-300-400-1001'
    badge_sha256 = '3c' * 32
}
$key = New-TestKeyText 1
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $actual = [Convert]::FromBase64String($key.Substring(9))
    $keyHash = [BitConverter]::ToString($sha256.ComputeHash($actual)).Replace('-', '').ToLowerInvariant()
} finally { $sha256.Dispose() }

$offer = $policy.Clone()
$offer.issued_utc = $now.ToUnixTimeSeconds().ToString()
$offer.expires_utc = $now.AddMinutes(5).ToUnixTimeSeconds().ToString()
$offer.encryption_key_sha256 = $keyHash

$signer = New-TestSigner
$stranger = New-TestSigner
$pinned = New-TestSigner
try {
    $pinned.ImportParameters($signer.ExportParameters($false))
    $signature = Sign-TestOffer $offer $signer
    $verified = Confirm-EidTransferOffer $offer $signature $key $policy $pinned -Now $now
    if ($verified -cne $key) { throw 'The authorized offer did not return the verified key.' }
    $issuedOffer = New-EidSignedTransferOffer $policy $key $signer -Now $now
    $verified = Confirm-EidTransferOffer $issuedOffer.Offer $issuedOffer.Signature $issuedOffer.TransferKey $policy $pinned -Now $now
    if ($verified -cne $key -or $issuedOffer.Offer.expires_utc -cne $offer.expires_utc) {
        throw 'The recipient did not issue a valid five-minute offer.'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $stationSigner = [Security.Cryptography.ECDsaCng]::new(256)
        $otherStationSigner = [Security.Cryptography.ECDsaCng]::new(256)
    } else {
        $stationSigner = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $otherStationSigner = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    }
    try {
        $ecOffer = New-EidSignedTransferOffer $policy $key $stationSigner -Now $now
        if ([Convert]::FromBase64String($ecOffer.Signature).Length -ne 64) { throw 'Expected fixed-width P-256 signature.' }
        $verified = Confirm-EidTransferOffer $ecOffer.Offer $ecOffer.Signature $key $policy $stationSigner -Now $now
        if ($verified -cne $key) { throw 'The P-256 signed offer did not verify.' }
        Assert-Rejected 'Wrong P-256 station' {
            Confirm-EidTransferOffer $ecOffer.Offer $ecOffer.Signature $key $policy $otherStationSigner -Now $now
        }
        Assert-Rejected 'ECDSA signature supplied for pinned RSA' {
            Confirm-EidTransferOffer $ecOffer.Offer $ecOffer.Signature $key $policy $pinned -Now $now
        }
        $fixture = [Text.Encoding]::ASCII.GetBytes('synthetic P-256 encrypted enrollment')
        $sig = New-EidTransferEnvelopeSignature $ecOffer.Offer $fixture $otherStationSigner -Now $now
        $hash = Confirm-EidTransferEnvelope $ecOffer.Offer $fixture $sig $otherStationSigner -Now $now
        $ack = New-EidTransferAcknowledgement $ecOffer.Offer $hash $stationSigner
        Confirm-EidTransferAcknowledgement $ecOffer.Offer $hash $ack $stationSigner
    } finally {
        $stationSigner.Dispose()
        $otherStationSigner.Dispose()
    }
    Assert-Rejected 'Recipient trying to sign its own station as the source' {
        $wrong = $policy.Clone(); $wrong.source_id = $wrong.target_id
        New-EidSignedTransferOffer $wrong $key $signer -Now $now
    }
    $sealed = [Text.Encoding]::ASCII.GetBytes('synthetic encrypted enrollment')
    $sourcePin = New-TestSigner
    try {
        $sourcePin.ImportParameters($stranger.ExportParameters($false))
        $seal = New-EidTransferEnvelopeSignature $issuedOffer.Offer $sealed $stranger -Now $now
        $envelopeHash = Confirm-EidTransferEnvelope $issuedOffer.Offer $sealed $seal $sourcePin -Now $now
        Assert-Rejected 'Envelope signed by the destination instead of source' {
            Confirm-EidTransferEnvelope $issuedOffer.Offer $sealed $seal $pinned -Now $now
        }
        Assert-Rejected 'Changed ciphertext' {
            $changed = [byte[]]$sealed.Clone(); $changed[3] = 0
            Confirm-EidTransferEnvelope $issuedOffer.Offer $changed $seal $sourcePin -Now $now
        }
        Assert-Rejected 'Envelope replay using a different pending offer' {
            $otherAttempt = $issuedOffer.Offer.Clone()
            $otherAttempt['attempt_id'] = '4d' * 16
            Confirm-EidTransferEnvelope $otherAttempt $sealed $seal $sourcePin -Now $now
        }
        Assert-Rejected 'Envelope for an expired pending offer' {
            Confirm-EidTransferEnvelope $issuedOffer.Offer $sealed $seal $sourcePin -Now $now.AddMinutes(5)
        }
        Assert-Rejected 'Envelope signature used as a target offer signature' {
            Confirm-EidTransferOffer $issuedOffer.Offer $seal $key $policy $sourcePin -Now $now
        }
        Assert-Rejected 'Oversized ciphertext' {
            New-EidTransferEnvelopeSignature $issuedOffer.Offer ([byte[]]::new(262145)) $stranger -Now $now
        }

        $receipt = New-EidTransferAcknowledgement $issuedOffer.Offer $envelopeHash $signer
        Confirm-EidTransferAcknowledgement $issuedOffer.Offer $envelopeHash $receipt $pinned
        Assert-Rejected 'Receipt signed by the source instead of target' {
            Confirm-EidTransferAcknowledgement $issuedOffer.Offer $envelopeHash $receipt $sourcePin
        }
        Assert-Rejected 'Receipt for different ciphertext' {
            Confirm-EidTransferAcknowledgement $issuedOffer.Offer ('0' * 64) $receipt $pinned
        }
        Assert-Rejected 'Receipt for different attempt' {
            $otherAttempt = $issuedOffer.Offer.Clone()
            $otherAttempt['attempt_id'] = '4d' * 16
            Confirm-EidTransferAcknowledgement $otherAttempt $envelopeHash $receipt $pinned
        }
        Assert-Rejected 'Envelope signature replayed as receipt' {
            Confirm-EidTransferAcknowledgement $issuedOffer.Offer $envelopeHash $seal $sourcePin
        }

        $calls = [System.Collections.Generic.List[string]]::new()
        $sealEnrollment = {
            param($VerifiedKey)
            $calls.Add('read')
            if ($VerifiedKey -cne $key) { throw 'Export received the wrong key.' }
            return ,$sealed
        }
        $openEnrollment = {
            param([byte[]]$Ciphertext)
            $calls.Add('open')
            if ([Convert]::ToBase64String($Ciphertext) -cne [Convert]::ToBase64String($sealed)) {
                throw 'Import received different bytes.'
            }
        }
        Assert-Rejected 'Substituted key before export' {
            Invoke-EidVerifiedTransferSeal $issuedOffer.Offer $issuedOffer.Signature (New-TestKeyText 2) $policy $pinned $stranger $sealEnrollment -Now $now
        }
        Assert-Rejected 'Incorrect source before import' {
            Invoke-EidVerifiedTransferOpen $issuedOffer.Offer $sealed $seal $pinned $openEnrollment -Now $now
        }
        if ($calls.Count -ne 0) { throw 'A failed verification accessed the enrollment.' }
        $envelope = Invoke-EidVerifiedTransferSeal $issuedOffer.Offer $issuedOffer.Signature $key $policy $pinned $stranger $sealEnrollment -Now $now
        $openedHash = Invoke-EidVerifiedTransferOpen $issuedOffer.Offer $envelope.Sealed $envelope.Signature $sourcePin $openEnrollment -Now $now
        if ($openedHash -cne $envelopeHash -or ($calls -join ',') -cne 'read,open') {
            throw 'Verified source and destination did not receive the expected payload.'
        }
        Assert-Rejected 'Failed import cannot report success' {
            Invoke-EidVerifiedTransferOpen $issuedOffer.Offer $sealed $seal $sourcePin { Write-Error 'Fixture write failed' } -Now $now
        }
    } finally { $sourcePin.Dispose() }
    $expected = "EID-TARGET-TRANSFER-OFFER-V1`n" +
        "attempt_id=$($policy.attempt_id)`nnonce=$($policy.nonce)`nsource_id=MC03-RCVNG-STTN`n" +
        "target_id=RUGGEDPC`nassignment_id=100`nsource_sid=$($policy.source_sid)`n" +
        "target_sid=$($policy.target_sid)`nbadge_sha256=$($policy.badge_sha256)`n" +
        "issued_utc=$($offer.issued_utc)`nexpires_utc=$($offer.expires_utc)`nencryption_key_sha256=$keyHash`n"
    $canonical = [Text.Encoding]::ASCII.GetString((Get-EidTransferOfferSigningBytes $offer))
    if ($canonical -cne $expected) { throw 'Canonical encoding differs from the V1 wire format.' }
    Assert-Rejected 'Wrong station signing key' { Confirm-EidTransferOffer $offer $signature $key $policy $stranger -Now $now }
    Assert-Rejected 'Substituted encryption key' { Confirm-EidTransferOffer $offer $signature (New-TestKeyText 2) $policy $pinned -Now $now }
    Assert-Rejected 'Unexpected offer key' {
        $changed = $offer.Clone(); $changed.extra = 'ignored'
        Confirm-EidTransferOffer $changed $signature $key $policy $pinned -Now $now
    }
    Assert-Rejected 'Substituted lifetime with original signature' {
        $changed = $offer.Clone(); $changed.expires_utc = $now.AddMinutes(3).ToUnixTimeSeconds().ToString()
        Confirm-EidTransferOffer $changed $signature $key $policy $pinned -Now $now
    }
    Assert-Rejected 'Signed offer with an excessive lifetime' {
        $changed = $offer.Clone(); $changed.expires_utc = $now.AddSeconds(301).ToUnixTimeSeconds().ToString()
        Confirm-EidTransferOffer $changed (Sign-TestOffer $changed $signer) $key $policy $pinned -Now $now
    }
    Assert-Rejected 'Encryption key containing newline' {
        Confirm-EidTransferOffer $offer $signature ($key + "`n") $policy $pinned -Now $now
    }
    Assert-Rejected 'Expired offer' { Confirm-EidTransferOffer $offer $signature $key $policy $pinned -Now $now.AddMinutes(5) }
    Assert-Rejected 'Future offer beyond clock skew' { Confirm-EidTransferOffer $offer $signature $key $policy $pinned -Now $now.AddSeconds(-31) }
    foreach ($field in $policy.Keys) {
        $other = $policy.Clone()
        $other[$field] = switch ($field) {
            'attempt_id' { '4d' * 16 }
            'nonce' { '5e' * 32 }
            'source_id' { 'WIPESTATION' }
            'target_id' { 'SHIPPINGSTATION' }
            'assignment_id' { '101' }
            'source_sid' { 'S-1-5-21-100-200-300-1002' }
            'target_sid' { 'S-1-5-21-200-300-400-1002' }
            'badge_sha256' { '6f' * 32 }
        }
        Assert-Rejected "Offer for a different $field" {
            Confirm-EidTransferOffer $offer $signature $key $other $pinned -Now $now
        }
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        # Match the Windows v0.4.1 public-blob export using an ephemeral key.
        $recipient = [Security.Cryptography.RSACng]::new(3072)
        $digest = [Security.Cryptography.SHA256]::Create()
        try {
            $blob = $recipient.Key.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPublicBlob)
            $windowsKey = 'EIDTKEY1:' + [Convert]::ToBase64String($blob)
            $windowsOffer = $offer.Clone()
            $windowsOffer.encryption_key_sha256 = [BitConverter]::ToString($digest.ComputeHash($blob)).Replace('-', '').ToLowerInvariant()
            $verified = Confirm-EidTransferOffer $windowsOffer (Sign-TestOffer $windowsOffer $signer) $windowsKey $policy $pinned -Now $now
            if ($verified -cne $windowsKey) { throw 'A Windows CNG transfer key was not verified.' }
        } finally {
            $digest.Dispose()
            $recipient.Dispose()
        }
    }
    Write-Output 'Signed transfer offer tests passed.'
} finally {
    $pinned.Dispose()
    $stranger.Dispose()
    $signer.Dispose()
}
