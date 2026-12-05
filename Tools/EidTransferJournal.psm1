Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'EidTransferOffer.psm1') -ErrorAction Stop

# The endpoint installer must create this local directory and restrict it to
# the endpoint identity and administrators. No path comes from the relay.
function Open-TransferJournalLock([string]$Directory) {
    $attributes = [IO.File]::GetAttributes($Directory)
    if (-not ($attributes -band [IO.FileAttributes]::Directory) -or
        ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The transfer journal requires a locally provisioned directory.'
    }
    return [IO.File]::Open((Join-Path $Directory 'transfer-attempts.lock'),
        [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
}

function Read-TransferJournal([string]$Directory) {
    $file = [IO.FileInfo]::new((Join-Path $Directory 'transfer-attempts.json'))
    if (-not $file.Exists) { return ,[object[]]@() }
    if ($file.Length -gt 1048576) { throw 'The transfer journal exceeds its size limit.' }
    $document = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($file.FullName)) -ErrorAction Stop
    if ($document.Version -ne 1 -or $document.Entries -isnot [array] -or $document.Entries.Count -gt 256) {
        throw 'The transfer journal has an invalid format.'
    }
    $attempts = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $document.Entries) {
        if ($entry.Offer.attempt_id -isnot [string] -or $entry.Offer.attempt_id -cnotmatch '\A[0-9a-f]{32}\z' -or
            -not $attempts.Add($entry.Offer.attempt_id) -or $entry.State -cnotin 'pending', 'importing', 'completed' -or
            (($entry.State -ceq 'completed') -ne ($null -ne $entry.Receipt))) {
            throw 'The transfer journal has an invalid attempt record.'
        }
    }
    return ,$document.Entries
}

function Save-TransferJournal([string]$Directory, [object[]]$Entries) {
    $path = Join-Path $Directory 'transfer-attempts.json'
    $temporary = Join-Path $Directory ('.transfer-attempts-' + [guid]::NewGuid().ToString('N'))
    $json = ConvertTo-Json -InputObject @{ Version = 1; Entries = $Entries } -Depth 6 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    if ($bytes.Length -gt 1048576) { throw 'The transfer journal exceeds its size limit.' }
    try {
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if ([IO.File]::Exists($path)) {
            [IO.File]::Replace($temporary, $path, [NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $path)
        }
    } finally { [IO.File]::Delete($temporary) }
}

function Register-EidTransferAttempt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$JournalDirectory,
        # This is the target's locally issued offer, not a relay request.
        [Parameter(Mandatory)][System.Collections.IDictionary]$LocalOffer,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $ErrorActionPreference = 'Stop'
    $null = Get-EidTransferOfferSigningBytes $LocalOffer
    $seconds = $Now.ToUnixTimeSeconds()
    if ([long]$LocalOffer.issued_utc -gt $seconds -or [long]$LocalOffer.expires_utc -le $seconds -or
        ([long]$LocalOffer.expires_utc - [long]$LocalOffer.issued_utc) -gt 300) {
        throw 'The local offer is outside its validity window.'
    }
    $lock = Open-TransferJournalLock $JournalDirectory
    try {
        $entries = Read-TransferJournal $JournalDirectory
        foreach ($entry in $entries) {
            if ($entry.Offer.attempt_id -ceq $LocalOffer.attempt_id) {
                throw 'This attempt has already been registered.'
            }
            if ($entry.State -ceq 'importing' -or
                ($entry.State -ceq 'pending' -and [long]$entry.Offer.expires_utc -gt $seconds)) {
                throw 'Another import is pending or requires reconciliation.'
            }
        }
        if ($entries.Count -ge 256) { throw 'The transfer journal is full.' }
        $entries += [pscustomobject]@{ Offer = $LocalOffer; State = 'pending'; Receipt = $null }
        Save-TransferJournal $JournalDirectory $entries
    } finally { $lock.Dispose() }
}

function Get-JournalAttempt([object[]]$Entries, [string]$AttemptId) {
    $matches = @($Entries | Where-Object { $_.Offer.attempt_id -ceq $AttemptId })
    if ($matches.Count -ne 1) { throw 'The attempt has no unique local journal record.' }
    return $matches[0]
}

function Invoke-EidJournaledTransferImport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$JournalDirectory,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z', Options='None')][string]$AttemptId,
        [Parameter(Mandatory)][byte[]]$Sealed,
        [Parameter(Mandatory)][string]$SourceSignature,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$PinnedSourceSigningKey,
        [Parameter(Mandatory)][Security.Cryptography.AsymmetricAlgorithm]$LocalTargetSigningKey,
        [Parameter(Mandatory)][scriptblock]$InstallEnrollment,
        [System.Collections.IDictionary]$ExpectedBinding,
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )
    $ErrorActionPreference = 'Stop'
    $lock = Open-TransferJournalLock $JournalDirectory
    try {
        $entries = Read-TransferJournal $JournalDirectory
        $entry = Get-JournalAttempt $entries $AttemptId
        if ($entry.State -cne 'pending') { throw 'This attempt is no longer pending.' }
        $offer = [ordered]@{}
        foreach ($field in $entry.Offer.PSObject.Properties) { $offer.Add($field.Name, $field.Value) }
        if ($null -ne $ExpectedBinding) {
            $fields = 'attempt_id','source_id','target_id','assignment_id','source_sid','target_sid','badge_sha256'
            if ($ExpectedBinding.Count -ne $fields.Count) { throw 'Incomplete current transfer approval.' }
            foreach ($name in $fields) {
                if ($ExpectedBinding.Keys -cnotcontains $name -or $ExpectedBinding[$name] -cne $offer[$name]) {
                    throw 'The pending offer no longer matches the approved badge assignment.'
                }
            }
        }
        $install = {
            param([byte[]]$VerifiedCiphertext)
            # Commit the claim before crossing into the Windows enrollment store.
            # If the process stops after this point, keep the claim for operator reconciliation.
            $entry.State = 'importing'
            Save-TransferJournal $JournalDirectory $entries
            & $InstallEnrollment $VerifiedCiphertext | Out-Null
        }
        $hash = Invoke-EidVerifiedTransferOpen $offer $Sealed $SourceSignature $PinnedSourceSigningKey $install -Now $Now
        $entry.Receipt = [pscustomobject]@{
            EnvelopeSha256 = $hash
            Signature = New-EidTransferAcknowledgement $offer $hash $LocalTargetSigningKey
        }
        $entry.State = 'completed'
        Save-TransferJournal $JournalDirectory $entries
        return $entry.Receipt
    } finally { $lock.Dispose() }
}

function Get-EidTransferReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$JournalDirectory,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z', Options='None')][string]$AttemptId
    )
    $lock = Open-TransferJournalLock $JournalDirectory
    try {
        $entry = Get-JournalAttempt (Read-TransferJournal $JournalDirectory) $AttemptId
        if ($entry.State -cne 'completed' -or $null -eq $entry.Receipt) { throw 'No completed receipt is available.' }
        return $entry.Receipt
    } finally { $lock.Dispose() }
}

Export-ModuleMember -Function Register-EidTransferAttempt, Invoke-EidJournaledTransferImport, Get-EidTransferReceipt
