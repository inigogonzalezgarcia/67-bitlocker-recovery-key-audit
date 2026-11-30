"""Loading: the Windows devices (devices.csv, from Intune), the state of each BitLocker volume (volumes.csv, from
Get-BitLockerVolume collected by a remediation script or ConfigMgr), the recovery keys backed up to Entra ID and Active
Directory (keys.csv: key IDs and dates only, never the keys) and who read a recovery key in the period (reads.csv, from
the Entra ID audit log), plus the review settings (settings.json). Forgiving column names, into plain dataclasses.
devices.csv is required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

DEVICE_ALIASES = {
    "name": ["Device", "DeviceName", "Name", "Computer"],
    "id": ["DeviceId", "AzureADDeviceId", "EntraDeviceId", "Id"],
    "join": ["Join", "JoinType", "TrustType"],
    "user": ["User", "PrimaryUser", "UserPrincipalName", "UPN"],
    "site": ["Site", "Office", "Location"],
    "model": ["Model"],
    "ownership": ["Ownership", "OwnerType", "ManagedDeviceOwnerType"],
    "os": ["OS", "OperatingSystem"],
    "last_sync": ["LastSync", "LastSyncDateTime", "LastCheckIn"],
    "encrypted": ["Encrypted", "IsEncrypted"],
}
VOLUME_ALIASES = {
    "device": ["Device", "DeviceName", "Computer"],
    "volume": ["Volume", "MountPoint", "Drive"],
    "type": ["Type", "VolumeType"],
    "status": ["Status", "VolumeStatus", "ConversionStatus"],
    "method": ["Method", "EncryptionMethod"],
    "protection": ["Protection", "ProtectionStatus"],
    "protectors": ["Protectors", "KeyProtector", "KeyProtectors"],
    "reported": ["Reported", "Time", "Timestamp"],
}
KEY_ALIASES = {
    "device": ["Device", "DeviceName", "Computer"],
    "device_id": ["DeviceId", "AzureADDeviceId"],
    "key_id": ["KeyId", "RecoveryKeyId", "RecoveryGuid", "Id"],
    "created": ["Created", "CreatedDateTime", "WhenCreated"],
    "volume": ["Volume", "VolumeType"],
    "store": ["Store", "Source", "Directory"],
}
READ_ALIASES = {
    "time": ["Time", "Timestamp", "ActivityDateTime"],
    "key_id": ["KeyId", "RecoveryKeyId"],
    "device": ["Device", "DeviceName"],
    "actor": ["Actor", "ReadBy", "InitiatedBy", "User"],
    "ticket": ["Ticket", "Incident", "Reference"],
    "reason": ["Reason", "Note"],
}
FILES = {"devices.csv": "Devices", "volumes.csv": "Volumes", "keys.csv": "Recovery keys", "reads.csv": "Key reads"}


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "encrypted"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and "T" in s:
        s = s.split(".")[0]
    s = re.sub(r"[+-]\d\d:\d\d$", "", s) if "T" in s else s
    if re.fullmatch(r"\d{10,13}", s):
        n = int(s)
        return datetime(1970, 1, 1) + timedelta(seconds=n / 1000 if n > 10**11 else n)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def join_type(v) -> str:
    """'Microsoft Entra joined' or 'AzureAd' -> Entra; 'Microsoft Entra hybrid joined' or 'ServerAd' (the trustType of a hybrid
    joined device in Entra ID) -> Hybrid; 'Domain joined' or 'AD' (in AD only) -> AD."""
    t = _norm(v).replace(" ", "")
    if "hybrid" in t or t == "serverad":
        return "Hybrid"
    if t in ("ad", "domain", "domainjoined", "onpremises") or t.startswith("domain"):
        return "AD"
    if "entra" in t or "azure" in t or t in ("aad", "cloud"):
        return "Entra"
    return v or ""


def volume_kind(v) -> str:
    """'OperatingSystem', 'OperatingSystemVolume', 'os', '1' -> OS; 'FixedData', 'fixedDataVolume', '2' -> Fixed; removable -> Removable."""
    t = _norm(v).replace(" ", "")
    if t.startswith("operating") or t in ("os", "1", "system"):
        return "OS"
    if t.startswith("fixed") or t in ("data", "2"):
        return "Fixed"
    if t.startswith("removable") or t == "3":
        return "Removable"
    return v or "OS"


def store(v) -> str:
    t = _norm(v).replace(" ", "")
    if t in ("ad", "activedirectory", "adds", "onpremises", "domain"):
        return "AD"
    return "Entra"


def method(v) -> str:
    """'XtsAes256', 'XTS-AES 256', 'Aes128' -> a compact name."""
    t = _norm(v).replace("-", "").replace(" ", "")
    m = re.fullmatch(r"(xtsaes|aescbc|aes)(128|256)(diffuser)?", t)
    if not m:
        return v or ""
    return {"xtsaes": "XtsAes", "aescbc": "Aes", "aes": "Aes"}[m.group(1)] + m.group(2)


@dataclass
class Device:
    name: str
    id: str = ""
    join: str = ""                  # Entra, Hybrid or AD
    user: str = ""
    site: str = ""
    model: str = ""
    ownership: str = "Corporate"
    os: str = "Windows"
    last_sync: datetime | None = None
    encrypted: bool | None = None

    @property
    def corporate(self) -> bool:
        return not _norm(self.ownership).startswith("personal")

    @property
    def windows(self) -> bool:
        return "windows" in _norm(self.os) or not self.os


@dataclass
class Volume:
    device: str
    volume: str
    kind: str = "OS"                # OS, Fixed, Removable
    status: str = ""                # FullyEncrypted, EncryptionInProgress, FullyDecrypted, ...
    method: str = ""
    protection: str = ""            # On, Off
    protectors: list = field(default_factory=list)
    reported: datetime | None = None

    @property
    def encrypted(self) -> bool:
        t = _norm(self.status).replace(" ", "")
        return t in ("fullyencrypted", "encrypted", "usedspaceonlyencrypted") or (t.endswith("encrypted") and "decrypt" not in t and "partially" not in t)

    @property
    def protected(self) -> bool:
        return _norm(self.protection) in ("on", "1", "protectionon", "true")


@dataclass
class Key:
    device: str
    device_id: str
    key_id: str
    created: datetime | None
    volume: str = "OS"
    store: str = "Entra"


@dataclass
class Read:
    time: datetime
    key_id: str
    device: str = ""
    actor: str = ""
    ticket: str = ""
    reason: str = ""


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    days: int = 30
    required_method: str = "XtsAes256"      # what the encryption policy asks for on OS and fixed drives
    stale_days: int = 14                    # no volume report or no Intune sync for longer than this
    max_keys: int = 4                       # OS volume keys kept for one device before it counts as clutter
    rotate_days: int = 7                    # a key read and not replaced within this many days
    repeat_reads: int = 3                   # recoveries of one device in the period
    model_devices: int = 4                  # devices of one model asking for their key in the same week...
    model_share: float = 5.0                # ...and at least this % of that model in the fleet
    burst_reads: int = 5                    # keys one person read in a single day
    score_amber: float = 97.0
    score_red: float = 90.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"endpoint": "Endpoint engineering", "security": "Security", "servicedesk": "Service desk"})


@dataclass
class Data:
    devices: list[Device]
    volumes: list[Volume] = field(default_factory=list)
    keys: list[Key] = field(default_factory=list)
    reads: list[Read] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    head = text.splitlines()[0] if text else ""
    delim = "," if head.count(",") >= head.count(";") else ";"
    return list(csv.DictReader(text.splitlines(), delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    s.required_method = method(s.required_method)
    return s


def key_name(name: str) -> str:
    """Device names compare without case or a domain suffix: LAP-0042, lap-0042.corp.example."""
    return str(name or "").split(".")[0].strip().lower()


def load(folder: Path) -> Data:
    folder = Path(folder)
    if not (folder / "devices.csv").exists():
        raise FileNotFoundError(f"{folder / 'devices.csv'} not found: see docs/data-format.md (export_intune.py writes it)")
    d = Data(devices=[], settings=_settings(folder / "settings.json"))
    seen = set()
    for r in _rows(folder / "devices.csv", DEVICE_ALIASES):
        if r.get("name") and key_name(r["name"]) not in seen:
            seen.add(key_name(r["name"]))
            enc = r.get("encrypted", "")
            d.devices.append(Device(r["name"], r.get("id", "").lower(), join_type(r.get("join")), r.get("user", ""), r.get("site", ""), r.get("model", ""),
                                    r.get("ownership") or "Corporate", r.get("os") or "Windows", parse_dt(r.get("last_sync")), yes(enc) if enc else None))
    f = folder / "volumes.csv"
    if f.exists():
        for r in _rows(f, VOLUME_ALIASES):
            if r.get("device"):
                prot = [p.strip() for p in re.split(r"[;|,+]", r.get("protectors", "")) if p.strip()]
                d.volumes.append(Volume(r["device"], (r.get("volume") or "C:").upper(), volume_kind(r.get("type")), r.get("status", ""), method(r.get("method")),
                                        r.get("protection", ""), prot, parse_dt(r.get("reported"))))
    key_files = sorted(folder.glob("keys*.csv"))          # keys.csv from Graph, keys-ad.csv from Active Directory
    for f in key_files:
        for r in _rows(f, KEY_ALIASES):
            if r.get("key_id") and (r.get("device") or r.get("device_id")):
                d.keys.append(Key(r.get("device", ""), r.get("device_id", "").lower(), r["key_id"].lower(), parse_dt(r.get("created")),
                                  volume_kind(r.get("volume") or "OS"), store(r.get("store"))))
    f = folder / "reads.csv"
    if f.exists():
        for r in _rows(f, READ_ALIASES):
            t = parse_dt(r.get("time"))
            if t and (r.get("key_id") or r.get("device")):
                d.reads.append(Read(t, r.get("key_id", "").lower(), r.get("device", ""), r.get("actor", ""), r.get("ticket", ""), r.get("reason", "")))
        d.reads.sort(key=lambda x: x.time)
    d.sources = {"devices.csv": len(d.devices)}
    for name, n in (("volumes.csv", len(d.volumes)), ("keys.csv", len(d.keys)), ("reads.csv", len(d.reads))):
        if (folder / name).exists() or name == "keys.csv" and key_files:
            d.sources[name] = n
    return d
