$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path $PSScriptRoot) 'BadgeTransfer\Assert-TransferStorageProtected.ps1')

function Get-BitLockerVolume {
    [CmdletBinding()]
    param([string]$MountPoint)
    if ($script:queryFailed) { Write-Error 'BitLocker query failed' }
    $script:volumes
}

function Assert-StorageDecision([string]$Name, [object[]]$Volumes, [bool]$Expected, [bool]$QueryFailed = $false) {
    $script:volumes = $Volumes
    $script:queryFailed = $QueryFailed
    $allowed = $true
    try { Assert-TransferStorageProtected } catch { $allowed = $false }
    if ($allowed -ne $Expected) { throw "Unexpected storage decision for $Name." }
}

$protected = [pscustomobject]@{ ProtectionStatus = 'On'; VolumeStatus = 'FullyEncrypted' }
$suspended = [pscustomobject]@{ ProtectionStatus = 'Off'; VolumeStatus = 'FullyEncrypted' }
$encrypting = [pscustomobject]@{ ProtectionStatus = 'On'; VolumeStatus = 'EncryptionInProgress' }
$decrypted = [pscustomobject]@{ ProtectionStatus = 'Off'; VolumeStatus = 'FullyDecrypted' }
Assert-StorageDecision 'protected' @($protected) $true
Assert-StorageDecision 'suspended' @($suspended) $false
Assert-StorageDecision 'encryption in progress' @($encrypting) $false
Assert-StorageDecision 'decrypted' @($decrypted) $false
Assert-StorageDecision 'missing status' @() $false
Assert-StorageDecision 'ambiguous status' @($protected, $protected) $false
Assert-StorageDecision 'failed query' @($protected) $false $true
Write-Output 'Transfer storage protection checks passed (7 cases).'
