#!/usr/bin/env python3
"""Read-only export from Microsoft Graph for keyaudit: devices.csv (the Windows devices in Intune and how each is joined),
keys.csv (the BitLocker recovery keys backed up to Entra ID: key ID, device, volume type and date only), reads.csv (who
read a recovery key, from the Entra ID audit log) and, with --remediation-id, volumes.csv (the output of
Get-BitLockerStatus.ps1 run as an Intune remediation). GET requests only, standard library only.

    export GRAPH_TOKEN=...      # an access token for Microsoft Graph with the permissions below
    python scripts/export_intune.py --out data --days 30 [--remediation-id <id of the remediation>]

Permissions (application or delegated, read only): DeviceManagementManagedDevices.Read.All, Device.Read.All,
BitLockerKey.ReadBasic.All (the key's metadata, never the key itself), AuditLog.Read.All and, for the remediation output,
DeviceManagementConfiguration.Read.All. The token is read from the environment and never written anywhere. Keys backed up
to Active Directory come from scripts/Export-ADRecoveryKeys.ps1. Check the field names against your tenant before relying
on the output: the audit log and remediation endpoints are not the same in every tenant and API version."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

GRAPH = "https://graph.microsoft.com"
# the BitLocker key API asks every caller to name itself
HEADERS = {"ocp-client-name": "keyaudit", "ocp-client-version": "1.0", "Accept": "application/json"}


def get_all(url: str, token: str) -> list:
    out = []
    while url:
        req = urllib.request.Request(url, method="GET", headers={"Authorization": f"Bearer {token}", **HEADERS})
        with urllib.request.urlopen(req, timeout=60) as r:
            page = json.loads(r.read().decode("utf-8"))
        out += page.get("value", [])
        url = page.get("@odata.nextLink")
    return out


def q(path: str, **params) -> str:
    return GRAPH + path + ("?" + urllib.parse.urlencode(params, safe="$,'= ") if params else "")


def write(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)
    print(f"{path}: {len(rows)} rows")


def devices(token: str) -> tuple[list, dict]:
    trust = {d.get("deviceId", "").lower(): d.get("trustType", "") for d in
             get_all(q("/v1.0/devices", **{"$select": "deviceId,trustType,displayName", "$top": "999"}), token)}
    rows, names = [], {}
    sel = "deviceName,azureADDeviceId,userPrincipalName,model,managedDeviceOwnerType,operatingSystem,lastSyncDateTime,isEncrypted"
    for m in get_all(q("/v1.0/deviceManagement/managedDevices", **{"$filter": "operatingSystem eq 'Windows'", "$select": sel}), token):
        dev_id = (m.get("azureADDeviceId") or "").lower()
        names[dev_id] = m.get("deviceName", "")
        rows.append([m.get("deviceName", ""), dev_id, trust.get(dev_id, ""), m.get("userPrincipalName", ""), "", m.get("model", ""),
                     m.get("managedDeviceOwnerType", ""), m.get("operatingSystem", ""), (m.get("lastSyncDateTime") or "")[:19],
                     str(m.get("isEncrypted", "")).lower()])
    return rows, names


def keys(token: str, names: dict) -> list:
    rows = []
    for k in get_all(q("/v1.0/informationProtection/bitlocker/recoveryKeys", **{"$select": "id,createdDateTime,deviceId,volumeType"}), token):
        dev_id = (k.get("deviceId") or "").lower()
        rows.append([names.get(dev_id, ""), dev_id, k.get("id", ""), (k.get("createdDateTime") or "")[:19], k.get("volumeType", ""), "Entra ID"])
    return rows


def reads(token: str, days: int) -> list:
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = f"activityDisplayName eq 'Read BitLocker key' and activityDateTime ge {since}"
    rows = []
    for a in get_all(q("/v1.0/auditLogs/directoryAudits", **{"$filter": flt}), token):
        who = ((a.get("initiatedBy") or {}).get("user") or {}).get("userPrincipalName") or ((a.get("initiatedBy") or {}).get("app") or {}).get("displayName", "")
        details = {x.get("key", ""): x.get("value", "") for x in a.get("additionalDetails") or []}
        key_id = next((v for k, v in details.items() if "keyid" in k.lower().replace(" ", "") or "keyidentifier" in k.lower()), "")
        target = next((t.get("displayName", "") for t in a.get("targetResources") or [] if t.get("type", "").lower() == "device"), "")
        rows.append([(a.get("activityDateTime") or "")[:19], key_id, target, who, "", a.get("result", "")])
    return rows


def volumes(token: str, remediation: str) -> list:
    """Each device's detection output of Get-BitLockerStatus.ps1: one 'C:|OperatingSystem|FullyEncrypted|XtsAes256|On|Tpm+RecoveryPassword'
    per volume, separated by ' ; '."""
    url = q(f"/beta/deviceManagement/deviceHealthScripts/{remediation}/deviceRunStates", **{"$expand": "managedDevice($select=deviceName)"})
    rows = []
    for s in get_all(url, token):
        name = (s.get("managedDevice") or {}).get("deviceName", "")
        when = (s.get("lastStateUpdateDateTime") or "")[:19]
        for part in (s.get("preRemediationDetectionScriptOutput") or "").split(" ; "):
            f = part.strip().split("|")
            if len(f) == 6:
                rows.append([name, *f, when])
    return rows


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=Path("data"))
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--remediation-id", help="the Intune remediation that runs Get-BitLockerStatus.ps1 as its detection script")
    a = p.parse_args()
    token = os.environ.get("GRAPH_TOKEN")
    if not token:
        print("error: set GRAPH_TOKEN to a Microsoft Graph access token", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    rows, names = devices(token)
    write(a.out / "devices.csv", ["Device", "DeviceId", "JoinType", "User", "Site", "Model", "Ownership", "OS", "LastSync", "Encrypted"], rows)
    write(a.out / "keys.csv", ["Device", "DeviceId", "KeyId", "Created", "Volume", "Store"], keys(token, names))
    try:
        write(a.out / "reads.csv", ["Time", "KeyId", "Device", "Actor", "Ticket", "Reason"], reads(token, a.days))
    except Exception as exc:                     # the audit log is optional; the rest of the review works without it
        print(f"key reads not exported ({exc}); the read checks will have nothing to look at", file=sys.stderr)
    if a.remediation_id:
        write(a.out / "volumes.csv", ["Device", "Volume", "Type", "Status", "Method", "Protection", "Protectors", "Reported"], volumes(token, a.remediation_id))
    print("Add the ticket of each key read from your ITSM tool (reads.csv, Ticket) and the site of each device if you have it (devices.csv, Site).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
