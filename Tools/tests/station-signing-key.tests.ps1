$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidStationSigningKey.psm1') -Force
Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidTransferOffer.psm1') -Force

function Assert-Rejected([string]$Name, [scriptblock]$Operation) {
    try { & $Operation | Out-Null } catch { return }
    throw "$Name was accepted."
}

$station = $env:COMPUTERNAME.ToUpperInvariant()
$keyId = [guid]::NewGuid().ToString('N')
$provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$name = "ATS.EID.Transfer.Signing.V1.$station.$keyId"
$options = [Security.Cryptography.CngKeyOpenOptions]::MachineKey
if ([Security.Cryptography.CngKey]::Exists($name, $provider, $options)) { throw 'Fixture key already exists.' }
$signer = $null
$pin = $null
try {
    $identity = New-EidStationSigningKey $station $keyId
    $persisted = Get-EidStationSigningIdentity $station $keyId
    if ($persisted.PublicKey -cne $identity.PublicKey -or $persisted.Sha256 -cne $identity.Sha256) {
        throw 'The persisted station identity differs from provisioning.'
    }
    Assert-Rejected 'Overwrite of an existing station signing key' { New-EidStationSigningKey $station $keyId }
    Assert-Rejected 'Key pin for a different station' { Open-EidStationSigningKey 'WRONG-STATION' $keyId $identity.Sha256 }
    Assert-Rejected 'Local key with a wrong fingerprint' { Open-EidStationSigningKey $station $keyId ('0' * 64) }
    Assert-Rejected 'Public key with a wrong fingerprint' { Import-EidStationSigningPin $identity.PublicKey ('0' * 64) }
    $signer = Open-EidStationSigningKey $station $keyId $identity.Sha256
    $pin = Import-EidStationSigningPin $identity.PublicKey $identity.Sha256
    Assert-Rejected 'Private key export' { $signer.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob) }
    $data = [Text.Encoding]::ASCII.GetBytes('ATS station key fixture')
    $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
    if (-not $pin.VerifyData($data, $signer.SignData($data, $hash), $hash)) {
        throw 'The reopened TPM signer did not match its pinned public key.'
    }
    $now = [DateTimeOffset]::UtcNow
    $offer = @{
        attempt_id = '1a' * 16
        nonce = '2b' * 32
        source_id = $station
        target_id = 'TEST-DESTINATION'
        assignment_id = '100'
        source_sid = 'S-1-5-21-100-200-300-1001'
        target_sid = 'S-1-5-21-200-300-400-1001'
        badge_sha256 = '3c' * 32
        issued_utc = $now.ToUnixTimeSeconds().ToString()
        expires_utc = $now.AddMinutes(5).ToUnixTimeSeconds().ToString()
        encryption_key_sha256 = '4d' * 32
    }
    $signature = New-EidTransferEnvelopeSignature $offer $data $signer -Now $now
    $null = Confirm-EidTransferEnvelope $offer $data $signature $pin -Now $now
    Write-Output ('Persistent TPM signer, ACL and public pin passed on ' + $station + '.')
} finally {
    if ($null -ne $pin) { $pin.Dispose() }
    if ($null -ne $signer) { $signer.Dispose() }
    if ([Security.Cryptography.CngKey]::Exists($name, $provider, $options)) {
        $fixture = [Security.Cryptography.CngKey]::Open($name, $provider, $options)
        try { $fixture.Delete() } finally { $fixture.Dispose() }
    }
    if ([Security.Cryptography.CngKey]::Exists($name, $provider, $options)) { throw 'Fixture key cleanup failed.' }
}
