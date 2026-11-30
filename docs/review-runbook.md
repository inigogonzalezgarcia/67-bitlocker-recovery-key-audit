# Running the BitLocker recovery key audit

## Every month

1. Export the devices, the keys, the key reads and the volume states with `scripts/export_intune.py` (read-only), and the
   keys in Active Directory with `scripts/Export-ADRecoveryKeys.ps1`. Add the ticket of each read from the ITSM tool.
2. Run `python -m keyaudit review data --out output` and open `output/report.html`.
3. Back up the missing keys first: an encrypted device with no key is a device whose data is lost the day it asks.
4. Take `key-pack.md` to the endpoint and security review; each decision gets an owner and a date.
5. Keep the score as `previous_score` for next month.

## When an encrypted device has no key

On the device, as an administrator:

```powershell
$v = Get-BitLockerVolume -MountPoint C:
$rp = $v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword'
if (-not $rp) { Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector; $v = Get-BitLockerVolume -MountPoint C:; $rp = $v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' }
BackupToAAD-BitLockerKeyProtector -MountPoint C: -KeyProtectorId $rp[0].KeyProtectorId          # Entra joined or hybrid
Backup-BitLockerKeyProtector -MountPoint C: -KeyProtectorId $rp[0].KeyProtectorId               # hybrid or domain joined, to AD
```

Then find out why the policy did not back it up, and set it so that encryption does not start until the key is stored.

## When a device is not encrypted

Check the TPM (`Get-Tpm`), WinRE (`reagentc /info`), the policy's report in Intune and any other policy that also sets
BitLocker. A drive stuck in *EncryptionInProgress* for days is often a full disk or a paused conversion.

## When protection is suspended

`Resume-BitLocker -MountPoint C:`. Then look at what suspended it: BIOS and firmware tools suspend BitLocker for the reboot
and, if the reboot never happens, it stays off.

## When a model starts asking for its key

Something changed what the TPM measures on that model: a BIOS or firmware update, a Secure Boot change, a new dock. Pause
the rollout, ask the vendor, and suspend BitLocker for one reboot before the update (`Suspend-BitLocker -MountPoint C:
-RebootCount 1`) when it starts again.

## When a key has been read

The person who read it can open the disk until the key changes. Rotate it from Intune (BitLocker key rotation), and
turn on rotation after use in the policy for Entra joined and hybrid devices. Every read should have a ticket; a person who
reads many keys in one day needs a conversation and, probably, a smaller role.

## Tidying the key store

Delete the device objects of retired devices in Entra ID and AD once they are confirmed gone; their keys go with them. When
a device is rebuilt under the same name, the old keys stay on the old object: delete it.

## What to keep as evidence

The pack, the CSVs and the exports of the month (without any recovery password: the exports never contain one), stored
where the team keeps its security reviews.
