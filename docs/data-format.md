# Data format

Up to four kinds of CSV file and a settings file in one folder. Comma or semicolon, UTF-8 or UTF-16. Column names are
forgiving: the names in brackets are also accepted. Only `devices.csv` is required; without the others the checks that need
them have nothing to look at. `scripts/export_intune.py` writes devices, keys, key reads and volumes from Microsoft Graph
(read-only); `scripts/Export-ADRecoveryKeys.ps1` writes the keys backed up to Active Directory.

## devices.csv: the Windows devices

| Column | Meaning |
|---|---|
| Device (DeviceName, Name, Computer) | Device name; compared without case or a domain suffix |
| DeviceId (AzureADDeviceId, EntraDeviceId) | The Entra ID device ID, used to match the keys backed up to Entra ID |
| JoinType (Join, TrustType) | `Microsoft Entra joined` or `AzureAd`; `Microsoft Entra hybrid joined` or `ServerAd`; `Domain joined` |
| User (PrimaryUser, UserPrincipalName) | The primary user |
| Site (Office, Location) | Optional: groups the devices that are not encrypted |
| Model | Used to find a model that starts asking for its key all at once |
| Ownership (OwnerType, ManagedDeviceOwnerType) | `Corporate`/`company` or `Personal`; personal devices are left out |
| OS (OperatingSystem) | Only Windows devices are reviewed |
| LastSync (LastSyncDateTime, LastCheckIn) | Last Intune check-in |
| Encrypted (IsEncrypted) | Intune's own flag, used when a device has no row in volumes.csv |

## volumes.csv: each BitLocker volume

The output of `Get-BitLockerVolume`, collected by `scripts/Get-BitLockerStatus.ps1` as the detection script of an Intune
remediation (or by a ConfigMgr script). One row per volume; removable drives are left out.

| Column | Meaning |
|---|---|
| Device (DeviceName, Computer) | As in devices.csv |
| Volume (MountPoint, Drive) | `C:`, `D:` |
| Type (VolumeType) | `OperatingSystem` or `FixedData` |
| Status (VolumeStatus) | `FullyEncrypted`, `EncryptionInProgress`, `FullyDecrypted`… Anything but fully (or used space only) encrypted counts as not encrypted |
| Method (EncryptionMethod) | `XtsAes256`, `XtsAes128`, `Aes256`, `Aes128` |
| Protection (ProtectionStatus) | `On` or `Off` (suspended) |
| Protectors (KeyProtector) | `Tpm+RecoveryPassword`, `TpmPin+RecoveryPassword`… (`+`, `;` or `,` between them) |
| Reported (Time) | When the script ran |

## keys.csv (and keys-ad.csv): the recovery keys

Every file whose name starts with `keys` is read, so the Entra ID export and the AD export can sit side by side. The
review reads the key's ID and date only; neither export asks for the key itself.

| Column | Meaning |
|---|---|
| Device (DeviceName, Computer) | The device the key belongs to; Graph does not return it, so the exporter fills it from devices.csv |
| DeviceId (AzureADDeviceId) | The Entra ID device ID; keys are matched by it first, then by name |
| KeyId (RecoveryKeyId, RecoveryGuid) | The key's ID, as the audit log names it when someone reads it |
| Created (CreatedDateTime, WhenCreated) | When the key was backed up |
| Volume (VolumeType) | `operatingSystemVolume`, `fixedDataVolume`, `removableDataVolume` (or 1, 2, 3); empty counts as the system drive |
| Store (Source) | `Entra ID` or `AD` |

A key that matches no device in devices.csv is a key of a device no longer managed (ORPHAN-KEYS).

## reads.csv: who read a recovery key

From the Entra ID audit log (activity *Read BitLocker key*); one row per read.

| Column | Meaning |
|---|---|
| Time (Timestamp, ActivityDateTime) | When |
| KeyId (RecoveryKeyId) | The key that was read |
| Device (DeviceName) | The device, when the log names it; otherwise found through the key |
| Actor (ReadBy, InitiatedBy) | Who read it |
| Ticket (Incident, Reference) | The ticket behind the read, from the ITSM tool. NO-TICKET only runs when at least one read has a ticket |
| Reason (Note) | Optional |

## settings.json

| Setting | Default | Meaning |
|---|---|---|
| organisation | | Name in the title |
| review | now | When the review runs |
| days | 30 | Period of key reads looked at |
| required_method | XtsAes256 | What the encryption policy asks for |
| stale_days | 14 | No Intune sync or volume report for longer than this |
| max_keys | 4 | System drive keys of one device before they count as clutter |
| rotate_days | 7 | A key read this long ago and not replaced |
| repeat_reads | 3 | Recoveries of one device in the period |
| model_devices, model_share | 4, 5 | Devices of one model asking for their key within seven days, and at least this % of that model |
| burst_reads | 5 | Keys one person read in a single day before it counts as a bulk read |
| score_amber, score_red | 97, 90 | Below these the result turns amber or red |
| previous_score | | Last review's score, for the trend |
| owners | | `endpoint`, `security` and `servicedesk` |

## The checks

| Code | When | Severity |
|---|---|---|
| NOT-ENCRYPTED | The system drive of a corporate Windows device is not fully encrypted (grouped by site) | RED |
| PROTECTION-OFF | Encrypted with protection suspended | RED |
| WEAK-METHOD | An encrypted system or fixed drive with a method other than `required_method` | AMBER |
| FIXED-NOT-ENCRYPTED | A fixed data drive not encrypted | AMBER |
| NO-KEY | An encrypted system drive with no key in Entra ID or AD (grouped by join type) | RED, due tomorrow |
| AD-ONLY | A hybrid joined device whose system drive keys are all in AD | AMBER |
| DUPLICATE-KEYS | More than `max_keys` system drive keys | AMBER |
| ORPHAN-KEYS | Keys that match no device | AMBER |
| NOT-ROTATED | A key read at least `rotate_days` ago with no newer system drive key | AMBER |
| REPEATED-RECOVERY | `repeat_reads` or more reads of one device's key in the period | AMBER, RED at twice that |
| MODEL-PATTERN | `model_devices` or more devices of one model, and `model_share` % of it, read within seven days | RED |
| BULK-READ | One person read more than `burst_reads` keys in a day (left out of the two checks above) | AMBER, RED at twice that |
| NO-TICKET | Reads with no ticket | AMBER |
| NO-REPORT | No Intune sync, or no volume report, for over `stale_days` | AMBER |

Red findings are due in six days and amber ones in 24, unless the check says otherwise.

## The score

The share of corporate Windows devices with no finding: system drive encrypted with protection on and the required method,
fixed drives encrypted, a key backed up (in Entra ID for hybrid devices too), not too many old keys, keys rotated after a
read, not asking for its key again and again, and reporting.
