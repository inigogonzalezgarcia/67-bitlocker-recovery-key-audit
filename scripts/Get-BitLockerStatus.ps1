<#
.SYNOPSIS
  Detection script for an Intune remediation (or a ConfigMgr script): the state of every BitLocker volume on the device,
  on one line, for keyaudit's volumes.csv. Read-only: it changes nothing and never reads a recovery password.

.DESCRIPTION
  Output: one "Volume|Type|Status|Method|Protection|Protectors" per volume, separated by " ; ", for example
    C:|OperatingSystem|FullyEncrypted|XtsAes256|On|Tpm+RecoveryPassword ; D:|FixedData|FullyDecrypted|None|Off|
  Run it as the detection script of a remediation with no remediation script, in the system context, 64-bit, daily.
  export_intune.py --remediation-id reads the output back. It always exits 0, so the remediation reports "without issues".
#>
$ErrorActionPreference = 'Stop'
try {
    $parts = foreach ($v in Get-BitLockerVolume | Where-Object { $_.VolumeType -ne 'Removable' } | Sort-Object MountPoint) {
        $protectors = ($v.KeyProtector | ForEach-Object { $_.KeyProtectorType.ToString() } | Sort-Object -Unique) -join '+'
        '{0}|{1}|{2}|{3}|{4}|{5}' -f $v.MountPoint, $v.VolumeType, $v.VolumeStatus, $v.EncryptionMethod, $v.ProtectionStatus, $protectors
    }
    Write-Output ($parts -join ' ; ')
} catch {
    Write-Output "error: $($_.Exception.Message)"
}
exit 0
