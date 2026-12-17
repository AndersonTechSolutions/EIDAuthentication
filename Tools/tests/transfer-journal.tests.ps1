$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidTransferJournal.psm1') -Force
Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidTransferOffer.psm1') -Force

function Assert-Rejected([string]$Name, [scriptblock]$Operation) {
    try { & $Operation | Out-Null } catch { return }
    throw "$Name was accepted"
}

function New-FixtureSigner {
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        return [Security.Cryptography.RSACng]::new(3072)
    }
    $key = [Security.Cryptography.RSA]::Create()
    $key.KeySize = 3072
    return $key
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('ats-journal-fixture-' + [guid]::NewGuid().ToString('N'))
$journal = New-Item -ItemType Directory -Path $testRoot
$source = New-FixtureSigner
$target = New-FixtureSigner
$now = [DateTimeOffset]::Parse('2026-11-25T19:24:00Z')
$context = @{
    attempt_id = '1a' * 16
    nonce = '2b' * 32
    source_id = 'SHIPPINGSTATION'
    target_id = 'WIPESTATION'
    assignment_id = '100'
    source_sid = 'S-1-5-21-100-200-300-1001'
    target_sid = 'S-1-5-21-200-300-400-1001'
    badge_sha256 = '3c' * 32
}
$header = [byte[]](82, 83, 65, 49, 0, 12, 0, 0, 3, 0, 0, 0, 128, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
$modulus = [byte[]]::new(384)
$modulus[0] = 128
$modulus[383] = 1
$key = 'EIDTKEY1:' + [Convert]::ToBase64String([byte[]]($header + @(1, 0, 1) + $modulus))

try {
    $offer = (New-EidSignedTransferOffer $context $key $target -Now $now).Offer
    $cipher = [Text.Encoding]::ASCII.GetBytes('synthetic payload only')
    $signature = New-EidTransferEnvelopeSignature $offer $cipher $source -Now $now
    $calls = [System.Collections.Generic.List[string]]::new()
    $install = {
        param([byte[]]$Data)
        $calls.Add('install')
        try {
            $second = [IO.File]::Open((Join-Path $journal.FullName 'transfer-attempts.lock'),
                [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch [IO.IOException] { return }
        $second.Dispose()
        throw 'The journal released its lock during installation.'
    }
    Register-EidTransferAttempt $journal.FullName $offer -Now $now

    Assert-Rejected 'Second pending offer' {
        $other = $context.Clone(); $other.attempt_id = '4d' * 16
        Register-EidTransferAttempt $journal.FullName (New-EidSignedTransferOffer $other $key $target -Now $now).Offer -Now $now
    }
    Assert-Rejected 'Fake source before install' {
        Invoke-EidJournaledTransferImport $journal.FullName $context.attempt_id $cipher $signature $target $target $install -Now $now
    }
    if ($calls.Count -ne 0) { throw 'Rejected envelope called the importer.' }

    $receipt = Invoke-EidJournaledTransferImport $journal.FullName $context.attempt_id $cipher $signature $source $target $install -Now $now
    Confirm-EidTransferAcknowledgement $offer $receipt.EnvelopeSha256 $receipt.Signature $target
    # A fresh PowerShell module reads the result from disk after the first caller exits.
    Remove-Module EidTransferJournal
    Import-Module (Join-Path (Split-Path $PSScriptRoot) 'EidTransferJournal.psm1') -Force
    $saved = Get-EidTransferReceipt $journal.FullName $context.attempt_id
    if ($saved.Signature -cne $receipt.Signature) { throw 'Completed import receipt was lost.' }
    Assert-Rejected 'Replay after reload' {
        Invoke-EidJournaledTransferImport $journal.FullName $context.attempt_id $cipher $signature $source $target $install -Now $now
    }
    if ($calls.Count -ne 1) { throw 'The enrollment was installed more than once.' }

    $other = $context.Clone()
    $other.attempt_id = '4d' * 16
    $offer = (New-EidSignedTransferOffer $other $key $target -Now $now).Offer
    $signature = New-EidTransferEnvelopeSignature $offer $cipher $source -Now $now
    Register-EidTransferAttempt $journal.FullName $offer -Now $now
    Assert-Rejected 'Interrupted install' {
        Invoke-EidJournaledTransferImport $journal.FullName $other.attempt_id $cipher $signature $source $target {
            throw 'Synthetic interruption after the import claim.'
        } -Now $now
    }
    Assert-Rejected 'Ambiguous import must not retry' {
        Invoke-EidJournaledTransferImport $journal.FullName $other.attempt_id $cipher $signature $source $target $install -Now $now
    }
    Assert-Rejected 'Ambiguous import must not report a receipt' {
        Get-EidTransferReceipt $journal.FullName $other.attempt_id
    }
    Assert-Rejected 'Ambiguous import must stop new attempts even after expiry' {
        $new = $context.Clone(); $new.attempt_id = '5e' * 16
        $later = $now.AddMinutes(6)
        Register-EidTransferAttempt $journal.FullName (New-EidSignedTransferOffer $new $key $target -Now $later).Offer -Now $later
    }
    if ($calls.Count -ne 1) { throw 'Ambiguous state ran an install again.' }
    $json = Get-Content (Join-Path $journal.FullName 'transfer-attempts.json') -Raw
    if ($json.Contains('synthetic payload') -or $json.Contains([Convert]::ToBase64String($cipher))) {
        throw 'The journal retained a sealed payload.'
    }
    Write-Output 'Durable transfer journal tests passed.'
} finally {
    $source.Dispose()
    $target.Dispose()
    Remove-Item -LiteralPath $journal.FullName -Recurse -Force
}
