Set-StrictMode -Version Latest

$script:Provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$script:MachineKey = [Security.Cryptography.CngKeyOpenOptions]::MachineKey
$script:DaclProperty = [Enum]::ToObject([Security.Cryptography.CngPropertyOptions], 4)
$script:ServiceName = 'AtsBadgeTransfer'
$script:PublicPrefix = 'EIDSIGP256V1:'

function Get-StationKeyName([string]$StationId, [string]$KeyId) {
    if ($StationId -cnotmatch '\A[A-Z0-9][A-Z0-9-]{0,63}\z' -or
        $StationId -cne $env:COMPUTERNAME.ToUpperInvariant() -or
        $KeyId -cnotmatch '\A[0-9a-f]{32}\z') {
        throw 'Signing key coordinates do not match this station.'
    }
    return "ATS.EID.Transfer.Signing.V1.$StationId.$KeyId"
}

function Get-SigningServiceSid {
    # Derive the exact virtual service SID from Windows. A relay never supplies it.
    $output = & "$env:windir\System32\sc.exe" showsid $script:ServiceName
    $sid = [regex]::Match(($output -join ' '), 'S-1-5-80(?:-[0-9]+){5}(?![0-9-])').Value
    if ($LASTEXITCODE -ne 0 -or -not $sid) { throw 'Could not resolve the station signing service SID.' }
    return $sid
}

function Get-PublicHash([byte[]]$Blob) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($Blob)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Assert-P256PublicBlob([byte[]]$Blob) {
    # BCRYPT_ECDSA_PUBLIC_P256_MAGIC (ECS1), 32-byte coordinates.
    if ($Blob.Length -ne 72 -or [BitConverter]::ToString($Blob, 0, 8) -cne '45-43-53-31-20-00-00-00') {
        throw 'Invalid P-256 station public key.'
    }
}

function Get-VerifiedStationKeyBlob([Security.Cryptography.CngKey]$Key, [string]$ServiceSid) {
    if (-not $Key.IsMachineKey) { throw 'Station signing key is outside the machine store.' }
    if ($Key.Provider.Provider -cne $script:Provider.Provider) { throw 'Station signing key is outside the platform provider.' }
    # The platform provider reports ECDSA for a named curve. The raw public
    # blob below independently validates the exact P-256 algorithm identifier.
    if ($Key.Algorithm.Algorithm -cnotin 'ECDSA', 'ECDSA_P256') {
        throw "Station signing key algorithm is $($Key.Algorithm.Algorithm)."
    }
    if ($Key.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing) { throw "Station key usage is $($Key.KeyUsage)." }
    if ($Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw 'Station signing key permits export.' }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
        $Key.GetProperty('Security Descr', $script:DaclProperty).GetValue(), 0)
    $sddl = $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::Access)
    # The platform provider maps generic rights to file rights and may set AI.
    $expected = "(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$ServiceSid)"
    if ($sddl -cnotin @(('D:P' + $expected), ('D:PAI' + $expected))) {
        throw 'Station signing key access does not match the protected ACL.'
    }
    $blob = $Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    Assert-P256PublicBlob $blob
    return ,$blob
}

function New-StationIdentityRecord([string]$StationId, [string]$KeyId, [byte[]]$Blob) {
    [pscustomobject]@{
        StationId = $StationId
        KeyId = $KeyId
        PublicKey = $script:PublicPrefix + [Convert]::ToBase64String($Blob)
        Sha256 = Get-PublicHash $Blob
    }
}

function New-EidStationSigningKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StationId,
        [Parameter(Mandatory)][string]$KeyId
    )
    $ErrorActionPreference = 'Stop'
    $name = Get-StationKeyName $StationId $KeyId
    $serviceSid = Get-SigningServiceSid
    $acl = [Security.AccessControl.RawSecurityDescriptor]::new("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;$serviceSid)")
    $bytes = [byte[]]::new($acl.BinaryLength)
    $acl.GetBinaryForm($bytes, 0)
    $parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $parameters.Provider = $script:Provider
    $parameters.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $parameters.Parameters.Add([Security.Cryptography.CngProperty]::new('Security Descr', $bytes, $script:DaclProperty))
    # Create without overwrite. Rotation uses a new key ID.
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, $name, $parameters)
    try {
        $blob = Get-VerifiedStationKeyBlob $key $serviceSid
        New-StationIdentityRecord $StationId $KeyId $blob
    } catch {
        $key.Delete()
        throw
    } finally { $key.Dispose() }
}

function Get-EidStationSigningIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StationId,
        [Parameter(Mandatory)][string]$KeyId
    )
    $name = Get-StationKeyName $StationId $KeyId
    $serviceSid = Get-SigningServiceSid
    $key = [Security.Cryptography.CngKey]::Open($name, $script:Provider, $script:MachineKey)
    try {
        $blob = Get-VerifiedStationKeyBlob $key $serviceSid
        New-StationIdentityRecord $StationId $KeyId $blob
    } finally { $key.Dispose() }
}

function Open-EidStationSigningKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StationId,
        [Parameter(Mandatory)][string]$KeyId,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z', Options='None')][string]$ApprovedSha256
    )
    $ErrorActionPreference = 'Stop'
    $name = Get-StationKeyName $StationId $KeyId
    $serviceSid = Get-SigningServiceSid
    $key = [Security.Cryptography.CngKey]::Open($name, $script:Provider, $script:MachineKey)
    try {
        $blob = Get-VerifiedStationKeyBlob $key $serviceSid
        if ((Get-PublicHash $blob) -cne $ApprovedSha256) { throw 'Local signing key does not match its approved pin.' }
        return [Security.Cryptography.ECDsaCng]::new($key)
    } finally { $key.Dispose() }
}

function Import-EidStationSigningPin {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PublicKey,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z', Options='None')][string]$ApprovedSha256
    )
    if ($PublicKey -cnotmatch '\AEIDSIGP256V1:([A-Za-z0-9+/]{96})\z') { throw 'Invalid station public key encoding.' }
    $blob = [Convert]::FromBase64String($Matches[1])
    Assert-P256PublicBlob $blob
    if ((Get-PublicHash $blob) -cne $ApprovedSha256) { throw 'Station public key does not match its approved pin.' }
    $key = [Security.Cryptography.CngKey]::Import($blob, [Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    try { return [Security.Cryptography.ECDsaCng]::new($key) }
    finally { $key.Dispose() }
}

Export-ModuleMember -Function New-EidStationSigningKey, Get-EidStationSigningIdentity, Open-EidStationSigningKey, Import-EidStationSigningPin
