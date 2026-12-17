function Assert-TransferStorageProtected {
    # Enrollment work files and machine keys use paths under Windows and ProgramData.
    $storagePaths = [Environment]::SystemDirectory, $env:ProgramData
    $mountPoints = $storagePaths | ForEach-Object {
        [IO.Path]::GetPathRoot($_).TrimEnd('\')
    } | Select-Object -Unique
    foreach ($mountPoint in $mountPoints) {
        $volumes = @(Get-BitLockerVolume -MountPoint $mountPoint -ErrorAction Stop)
        if ($volumes.Count -ne 1 -or $volumes[0].ProtectionStatus -ne 'On' -or
            $volumes[0].VolumeStatus -ne 'FullyEncrypted') {
            throw 'Badge transfers require fully encrypted storage with BitLocker protection on.'
        }
    }
}
