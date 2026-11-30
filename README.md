# BitLocker Recovery Key Audit

The question for the endpoint and security review once a month: if any laptop asked for its BitLocker recovery key this
morning, would the service desk find it, and should it? It reads the Windows devices in Intune, the state of every
BitLocker volume, the recovery keys backed up to Entra ID and Active Directory (their IDs and dates, never the keys) and
who read a key in the last 30 days, and puts together:

- **Encryption:** corporate devices whose system drive is not encrypted, encrypted with protection suspended, or encrypted with a weaker method than the policy asks for, and fixed data drives left unencrypted.
- **Recovery keys:** encrypted devices with no key backed up anywhere, hybrid devices whose key is only in Active Directory, devices with a pile of old keys, and keys of devices that are no longer managed.
- **Recoveries and key reads:** keys read and never rotated, a device that keeps asking for its key, a model that starts asking all at once (a BIOS or firmware rollout), reads with no ticket and one person reading many keys in a day.
- **Reporting:** devices that stopped syncing or reporting, so their state may be old.

Every finding has an owner and a due date, the share of devices with no finding is the **score**, the choices (back up the
missing keys, encrypt what is not, find what makes devices ask for their key, rotate the keys that were read, get the
silent devices reporting, bring the drives up to the policy's method, tidy the key store) become **decisions**, and
`key-pack.md` is the page for the review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only Python script exports
the devices, keys, key reads and volume states from Microsoft Graph, and a read-only PowerShell script exports the keys in
Active Directory.

It sits next to [02-intune-compliance-report](https://github.com/inigogonzalezgarcia/02-intune-compliance-report), for
device compliance as a whole, [52-endpoint-security-coverage](https://github.com/inigogonzalezgarcia/52-endpoint-security-coverage),
for the security agents on each device, and [41-windows-update-ring-tracker](https://github.com/inigogonzalezgarcia/41-windows-update-ring-tracker),
for the updates that, like a BIOS rollout, can make devices ask for their key.

![Report generated from the demo data](docs/report.webp)

## Why

BitLocker is easy to switch on and hard to keep honest:

- a laptop was encrypted while the step that backs up the key failed, so the first time it asks for its key, the data is gone;
- a BIOS update suspended protection for the reboot that never came, and the disk now opens without the TPM check;
- the same update made seven ThinkPads ask for their key in four days, and the service desk read each key out over the phone;
- a key read out over the phone is still the key a week later;
- an admin account read 23 keys in one afternoon for an export nobody approved for that.

The audit reads the devices, the drives, the keys and the reads together, and turns them into a short list of decisions.
The limits are in `settings.json`; the rules are in `keyaudit/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Encryption | NOT-ENCRYPTED, PROTECTION-OFF | System drive not encrypted; encrypted with protection suspended | RED |
| Encryption | WEAK-METHOD, FIXED-NOT-ENCRYPTED | A method other than the policy's; a fixed data drive not encrypted | AMBER |
| Recovery keys | NO-KEY | An encrypted system drive with no key in Entra ID or AD | RED, due tomorrow |
| Recovery keys | AD-ONLY, DUPLICATE-KEYS, ORPHAN-KEYS | Hybrid device with its key only in AD; too many old keys; keys of devices no longer managed | AMBER |
| Recoveries and key reads | MODEL-PATTERN | Several devices of one model asking for their key in the same week | RED |
| Recoveries and key reads | REPEATED-RECOVERY, BULK-READ | One device asking again and again; one person reading many keys in a day | AMBER, RED at twice the limit |
| Recoveries and key reads | NOT-ROTATED, NO-TICKET | A key read and still the same key; a read with no ticket | AMBER |
| Reporting | NO-REPORT | No Intune sync or volume report for weeks | AMBER |

The limits are this tool's example of an organisation's own, not Microsoft's defaults or a standard. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, the models that asked for their keys, every key read, every device with a finding |
| `key-pack.md` | One page for the review: result, decisions, red and amber findings, the models that asked for their keys, headlines |
| `devices-review.csv` | Each device with its join type, model, system drive state, method, protection, protectors, keys in Entra ID and AD, reads and findings |
| `reads.csv`, `models.csv` | Every key read of the period; each model with how many of its devices asked for their key and its busiest week |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/67-bitlocker-recovery-key-audit.git
cd 67-bitlocker-recovery-key-audit
python -m keyaudit demo
```

Open `output/report.html` and `output/key-pack.md`.

### The demo data

The demo is a made-up engineering firm, Fabrikam Engineering, with offices in Madrid and Valencia and a warehouse in
Porto, auditing BitLocker on Monday 30 November 2026 with the last 30 days: 412 corporate Windows devices (227 Entra
joined and 185 hybrid joined) and six personal ones left out of scope, 420 volumes, 753 recovery keys (201 of them in
Active Directory) and 64 key reads.

Everything is fictional: the company, the names, the devices and the figures. The problems are placed on purpose:

- **Encryption:** six system drives not encrypted, three of them on warehouse desktops in Porto and one stuck in progress; four ThinkPads with protection suspended; 22 Valencia desktops from an old image on XTS-AES 128 and three on AES-CBC 128, against a policy of XTS-AES 256; two engineering workstations with the data drive not encrypted.
- **Recovery keys:** nine encrypted devices with no key anywhere (six Entra joined laptops and three hybrid desktops, one of them with no recovery password on the drive); 14 hybrid desktops with their key only in AD; five loan laptops rebuilt again and again with six to nine keys each; 30 keys of 12 devices that left the inventory, the oldest from 2023.
- **Recoveries and key reads:** a BIOS update for the ThinkPad T14 Gen 4 made seven of them ask for their key between 12 and 15 November; a Valencia laptop on a faulty dock asked five times; 11 hybrid desktops had their key read and never rotated; four reads have no ticket; an admin account read 23 keys in one afternoon.
- **Reporting:** seven devices have not synced for 17 to 63 days.

The result: **RED**; 331 of 412 devices (80.3 %) with no finding, 1.3 points down on the last review; 8 red and 9 amber
findings and 7 decisions.

## Use it with your own data

1. Get a Microsoft Graph access token with read-only permissions (`DeviceManagementManagedDevices.Read.All`, `Device.Read.All`, `BitLockerKey.ReadBasic.All`, `AuditLog.Read.All`) and export:
   ```bash
   export GRAPH_TOKEN=...
   python scripts/export_intune.py --out data --days 30
   ```
   `BitLockerKey.ReadBasic.All` returns each key's ID, device, volume type and date, not the key itself.
2. For the state of each volume, run `scripts/Get-BitLockerStatus.ps1` as the detection script of an Intune remediation with no remediation script, then add `--remediation-id <its id>` to the export (it also needs `DeviceManagementConfiguration.Read.All`). Without it, the review uses Intune's own encrypted flag.
3. For hybrid and domain joined devices, export the keys in Active Directory (read-only, never the recovery password):
   ```powershell
   .\scripts\Export-ADRecoveryKeys.ps1 -SearchBase 'OU=Workstations,DC=corp,DC=example' -Path .\data\keys-ad.csv
   ```
4. Add the ticket of each key read from the ITSM tool (`reads.csv`, Ticket) and, if you have it, the site of each device (`devices.csv`, Site).
5. Adjust `data/settings.json`: the policy's method, the limits and the owners, then build the outputs:
   ```bash
   python -m keyaudit review data/
   ```

The Graph field names, the audit log's details and the remediation output are worth checking against your own tenant
before relying on them. [docs/review-runbook.md](docs/review-runbook.md) has the monthly cycle and what to do when a device
has no key, is not encrypted, has protection suspended, or a model starts asking for its key.

The exports contain device names, users and key IDs. Keep them inside your organisation:

- real files at the top level (`devices*.csv`, `volumes*.csv`, `keys*.csv`, `reads*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed;
- the token is read from the environment, never written to a file, and no export asks for a recovery password.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

17 tests: parsing of join types, methods, volume types and dates; healthy devices with no findings; personal devices out of scope; drives not encrypted and protection suspended; encrypted devices with no key, including one with no recovery password; keys matched by device ID and by name; keys from Entra ID and AD read together; weak methods and fixed drives; keys only in AD, old keys and keys of devices no longer managed; keys read and not rotated; a device asking again and a model asking all at once; bulk reads and reads with no ticket; devices not reporting; the score and the status; other column names and missing files; the demo end to end; and a deterministic demo.

## Next steps

- Run it every month and keep the score as `previous_score`.
- Read the tickets straight from the ITSM tool's API instead of adding them by hand.
- Add macOS FileVault keys from Intune next to BitLocker.
- Open a ticket for each red finding in the owning team's queue.

## Background

Built from my work on endpoint management and security:

- BitLocker on the Windows fleet, managed with Intune and Active Directory;
- Entra ID: devices, roles and Conditional Access;
- leading the Windows 11 migration of the Madrid offices.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own encryption policy, sites and owners;
- tickets from your service desk;
- the pack in your team's wiki or ticketing tool;
- ConfigMgr or MBAM instead of Intune.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
