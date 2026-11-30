<#
.SYNOPSIS
  Read-only export of the BitLocker recovery keys backed up to Active Directory, for keyaudit's keys.csv: the computer,
  the key ID and the date only. It never asks for msFVE-RecoveryPassword, so no recovery password leaves AD.

.EXAMPLE
  .\Export-ADRecoveryKeys.ps1 -SearchBase 'OU=Workstations,DC=corp,DC=example' -Path .\data\keys-ad.csv
  Then put the rows under the ones export_intune.py wrote (keys.csv), or keep both files and join them.

.NOTES
  Needs the ActiveDirectory module (RSAT) and an account allowed to read the msFVE-RecoveryInformation objects. AD does
  not record which volume a key is for, so these keys count as system drive keys.
#>
param(
    [Parameter(Mandatory)] [string] $SearchBase,
    [string] $Path = '.\keys-ad.csv'
)
Import-Module ActiveDirectory
Get-ADObject -SearchBase $SearchBase -Filter 'objectClass -eq "msFVE-RecoveryInformation"' -Properties whenCreated |
    ForEach-Object {
        # the object's name is "<date>{<key id>}" and its parent is the computer
        $computer = ($_.DistinguishedName -split ',', 3)[1] -replace '^CN='
        $keyId = if ($_.Name -match '\{([0-9A-Fa-f-]{36})\}') { $Matches[1] } else { $_.ObjectGUID.ToString() }
        [pscustomobject]@{
            Device   = $computer
            DeviceId = ''
            KeyId    = $keyId.ToLower()
            Created  = $_.whenCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Volume   = ''
            Store    = 'AD'
        }
    } | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Host "Written $Path"
