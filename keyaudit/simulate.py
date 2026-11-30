"""The fictional demo: Fabrikam Engineering, an engineering firm with offices in Madrid and Valencia and a warehouse in
Porto, auditing BitLocker on Monday 30 November 2026 with the last 30 days: 412 corporate Windows devices (and six
personal ones, out of scope), the state of their drives, the recovery keys backed up to Entra ID and Active Directory, and
every time someone read a key. Every company, name and figure is made up; the problems are placed on purpose. The output
is deterministic: the same files every run."""
from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

REVIEW = datetime(2026, 11, 30, 9, 0)
DAYS = 30
START = REVIEW - timedelta(days=DAYS)
DAY0 = START.replace(hour=0, minute=0)
DOMAIN = "fabrikam.example"

SETTINGS = {
    "organisation": "Fabrikam Engineering",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "days": DAYS,
    "required_method": "XtsAes256",
    "stale_days": 14,
    "max_keys": 4,
    "rotate_days": 7,
    "repeat_reads": 3,
    "model_devices": 4,
    "model_share": 5,
    "burst_reads": 5,
    "score_amber": 97,
    "score_red": 90,
    "previous_score": 81.6,
    "owners": {"endpoint": "Laura Peña (Endpoint engineering)", "security": "Daniel Ortega (Security)", "servicedesk": "Sofía Marín (Service desk lead)"},
}

LENOVO = "Lenovo ThinkPad T14 Gen 4"
# site, prefix, join, model, count
FLEET = [
    ("Madrid", "MAD-L", "Entra", "Dell Latitude 5440", 62),
    ("Madrid", "MAD-L", "Entra", LENOVO, 70),
    ("Madrid", "MAD-L", "Entra", "Microsoft Surface Laptop 5", 18),
    ("Madrid", "MAD-D", "Hybrid", "HP EliteDesk 800 G6", 66),
    ("Madrid", "MAD-W", "Hybrid", "Dell Precision 3660", 9),
    ("Madrid", "MAD-LOAN-", "Entra", "Dell Latitude 5440", 5),
    ("Valencia", "VLC-L", "Entra", "Dell Latitude 5440", 50),
    ("Valencia", "VLC-D", "Hybrid", "Dell OptiPlex 7010", 48),
    ("Valencia", "VLC-D", "Hybrid", "HP EliteDesk 800 G6", 22),
    ("Porto", "OPO-L", "Entra", "Dell Latitude 5440", 22),
    ("Porto", "OPO-D", "Hybrid", "HP ProDesk 400 G7", 40),
]
FIRST = ["Ana", "Luis", "Marta", "Pablo", "Elena", "Jorge", "Lucía", "Raúl", "Clara", "Iván", "Nuria", "Sergio", "Paula", "Diego", "Irene", "Hugo",
         "Carmen", "Álvaro", "Rosa", "Tomás", "Beatriz", "Miguel", "Inés", "Rubén", "Sara", "Javier", "Alba", "Óscar", "Noelia", "Adrián"]
LAST = ["García", "López", "Martín", "Sánchez", "Romero", "Navarro", "Torres", "Domínguez", "Vázquez", "Ramos", "Gil", "Serrano", "Molina", "Blanco",
        "Suárez", "Castro", "Ortiz", "Rubio", "Marín", "Sanz", "Iglesias", "Medina", "Garrido", "Cortés", "Lozano", "Cano", "Prieto", "Méndez"]
AGENTS = [f"ana.ruiz@{DOMAIN}", f"marcos.vela@{DOMAIN}", f"teresa.gomez@{DOMAIN}", f"pedro.alonso@{DOMAIN}"]
BULK = f"adm.jlopez@{DOMAIN}"


def _uuid(rnd: random.Random) -> str:
    h = f"{rnd.getrandbits(128):032x}"
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _ascii(s: str) -> str:
    return s.lower().translate(str.maketrans("áéíóúñ", "aeioun"))


def _csv(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def _t(x: datetime) -> str:
    return x.strftime("%Y-%m-%d %H:%M:%S")


def build(rnd: random.Random) -> dict:
    devices, counters = [], {}
    for site, prefix, join, model, n in FLEET:
        for _ in range(n):
            counters[prefix] = counters.get(prefix, 0) + 1
            name = f"{prefix}{counters[prefix]:02d}" if prefix.endswith("-") else f"{prefix}{counters[prefix]:04d}"
            f, l = rnd.choice(FIRST), rnd.choice(LAST)
            user = "" if prefix in ("MAD-LOAN-", "OPO-D") else f"{_ascii(f)}.{_ascii(l)}@{DOMAIN}"
            enrolled = REVIEW - timedelta(days=rnd.randint(60, 900), hours=rnd.randint(0, 23))
            devices.append({"name": name, "id": _uuid(rnd), "join": join, "user": user, "site": site, "model": model, "own": "Corporate",
                            "sync": REVIEW - timedelta(hours=rnd.randint(1, 70)), "enrolled": enrolled, "os": "FullyEncrypted",
                            "method": "XtsAes256", "prot": "On", "protectors": ["Tpm", "RecoveryPassword"], "fixed": None,
                            "keys": [], "reads": []})
    for i in range(6):
        devices.append({"name": f"BYOD-{i + 1:02d}", "id": _uuid(rnd), "join": "Entra", "user": f"{_ascii(rnd.choice(FIRST))}.{_ascii(rnd.choice(LAST))}@{DOMAIN}",
                        "site": "Madrid", "model": "Personal laptop", "own": "Personal", "sync": REVIEW - timedelta(days=rnd.randint(1, 5)),
                        "enrolled": REVIEW - timedelta(days=200), "os": None, "method": "", "prot": "", "protectors": [], "fixed": None, "keys": [], "reads": []})
    by = {x["name"]: x for x in devices}
    pick = lambda prefix, model=None: [x for x in devices if x["name"].startswith(prefix) and (model is None or x["model"] == model)]  # noqa: E731

    # the normal keys: Entra joined in Entra ID; hybrid in both (AD since the build, Entra since the policy), plus a few rotations
    for x in devices:
        if x["own"] != "Corporate":
            continue
        x["keys"].append({"store": "Entra" if x["join"] == "Entra" else "AD", "created": x["enrolled"] + timedelta(minutes=rnd.randint(20, 90)), "vol": "OS"})
        if x["join"] == "Hybrid":
            x["keys"].append({"store": "Entra", "created": max(x["enrolled"], datetime(2025, 3, 3)) + timedelta(days=rnd.randint(0, 9)), "vol": "OS"})
        if rnd.random() < 0.15:
            x["keys"].append({"store": "Entra", "created": min(x["enrolled"] + timedelta(days=rnd.randint(30, 200)), DAY0 - timedelta(days=rnd.randint(3, 40))), "vol": "OS"})
    for x in pick("MAD-W"):
        x["fixed"] = {"status": "FullyEncrypted", "method": "XtsAes256"}
        x["keys"].append({"store": "Entra", "created": x["enrolled"] + timedelta(hours=2), "vol": "Fixed"})

    # --- the problems placed on purpose
    # 9 encrypted devices with no key anywhere: six laptops enrolled while the escrow step failed, three hybrid desktops
    for n in ("MAD-L0007", "MAD-L0021", "MAD-L0090", "MAD-L0141", "VLC-L0012", "OPO-L0004", "MAD-D0012", "VLC-D0033", "OPO-D0019"):
        by[n]["keys"] = []
    by["VLC-D0033"]["protectors"] = ["Tpm"]
    # 6 system drives not encrypted
    for n, st in (("OPO-D0003", "FullyDecrypted"), ("OPO-D0027", "FullyDecrypted"), ("OPO-D0035", "FullyDecrypted"), ("VLC-L0044", "EncryptionInProgress"),
                  ("MAD-L0133", "FullyDecrypted"), ("MAD-D0051", "FullyDecrypted")):
        by[n].update(os=st, method="" if st == "FullyDecrypted" else "XtsAes256", prot="Off", protectors=[] if st == "FullyDecrypted" else ["Tpm", "RecoveryPassword"])
        if st == "FullyDecrypted":
            by[n]["keys"] = []
    # 4 ThinkPads with protection suspended since the BIOS update of 12 November
    for n in ("MAD-L0071", "MAD-L0088", "MAD-L0102", "MAD-L0125"):
        by[n].update(prot="Off", sync=datetime(2026, 11, 29, 18, 0) - timedelta(hours=rnd.randint(0, 30)))
    # 22 OptiPlex drives from the old image with XTS-AES 128, and 3 EliteDesks still on AES-CBC 128
    for x in pick("VLC-D", "Dell OptiPlex 7010")[:22]:
        x["method"] = "XtsAes128"
    for n in ("MAD-D0004", "MAD-D0017", "MAD-D0030"):
        by[n]["method"] = "Aes128"
    # 2 engineering workstations with the data drive not encrypted
    for n in ("MAD-W0003", "MAD-W0008"):
        by[n]["fixed"] = {"status": "FullyDecrypted", "method": ""}
        by[n]["keys"] = [k for k in by[n]["keys"] if k["vol"] == "OS"]
    # 14 hybrid desktops whose key is only in AD
    for x in pick("VLC-D", "HP EliteDesk 800 G6")[:9] + pick("OPO-D")[20:25]:
        x["keys"] = [k for k in x["keys"] if k["store"] == "AD"]
    # 5 loan laptops rebuilt again and again: 6 to 9 keys each
    for x in pick("MAD-LOAN-"):
        x["keys"] = [{"store": "Entra", "created": REVIEW - timedelta(days=40 * j + rnd.randint(20, 35)), "vol": "OS"} for j in range(rnd.randint(6, 9))]
    # 7 devices that stopped reporting
    for n, days in (("MAD-L0012", 41), ("MAD-L0055", 19), ("MAD-D0060", 63), ("VLC-L0029", 27), ("VLC-D0061", 17), ("OPO-L0015", 35), ("OPO-D0008", 22)):
        by[n]["sync"] = REVIEW - timedelta(days=days, hours=rnd.randint(1, 20))
    by["OPO-D0008"]["no_volume"] = True

    # --- key reads
    reads = []

    def read(x, when, actor, ticket, reason, rotate=True):
        k = sorted([k for k in x["keys"] if k["vol"] == "OS"], key=lambda k: k["created"])
        if not k:
            return
        reads.append({"x": x, "key": k[-1], "time": when, "actor": actor, "ticket": ticket, "reason": reason})
        x["reads"].append(when)
        if rotate:
            x["keys"].append({"store": "Entra", "created": when + timedelta(hours=rnd.randint(2, 30)), "vol": "OS"})

    healthy = [x for x in devices if x["own"] == "Corporate" and x["keys"] and x["join"] == "Entra" and x["model"] != LENOVO and x["name"] not in
               ("MAD-L0007", "MAD-L0021", "MAD-L0090", "MAD-L0141", "VLC-L0012", "OPO-L0004", "VLC-L0044", "MAD-L0133", "MAD-L0012", "MAD-L0055",
                "VLC-L0029", "OPO-L0015") and not x["name"].startswith("MAD-LOAN")]
    tickets = iter(range(48210, 49999, 7))
    # everyday recoveries: forgotten PIN, a new dock, a motherboard swap; rotated after use
    for j, x in enumerate(rnd.sample([y for y in healthy if y["name"] != "VLC-L0031"], 12)):
        when = DAY0 + timedelta(days=1 + (23 * j) // 10, hours=rnd.randint(8, 17), minutes=rnd.randint(0, 59))
        read(x, when, rnd.choice(AGENTS), f"INC-{next(tickets)}", rnd.choice(["Recovery screen after a dock change", "Motherboard replaced",
                                                                                    "Recovery screen after a firmware update", "User locked out at boot"]))
    # the BIOS update for the ThinkPads, pushed on Thursday 12 November
    thinkpads = [x for x in pick("MAD-L", LENOVO) if x["name"] not in ("MAD-L0071", "MAD-L0088", "MAD-L0102", "MAD-L0125", "MAD-L0090", "MAD-L0133")]
    hit = rnd.sample(thinkpads, 7)
    for j, x in enumerate(hit):
        when = datetime(2026, 11, 12, 9, 10) + timedelta(days=j % 4, hours=rnd.randint(0, 7), minutes=rnd.randint(0, 59))
        read(x, when, rnd.choice(AGENTS), f"INC-{next(tickets)}", "Recovery screen after the BIOS update")
        if j < 2:
            read(x, when + timedelta(days=2, hours=1), rnd.choice(AGENTS), f"INC-{next(tickets)}", "Asked again after a restart")
    # one Valencia laptop on a faulty dock: five times
    vl = by["VLC-L0031"]
    for j in range(5):
        read(vl, DAY0 + timedelta(days=4 + 5 * j, hours=9 + j), rnd.choice(AGENTS[:2]), f"INC-{next(tickets)}", "Recovery screen when docked")
    # 11 keys read and never rotated (hybrid desktops: rotation after use is off for them)
    for x in rnd.sample([x for x in pick("MAD-D", "HP EliteDesk 800 G6") + pick("VLC-D", "Dell OptiPlex 7010") if x["keys"] and x["name"] not in
                         ("MAD-D0012", "VLC-D0033", "MAD-D0051", "MAD-D0060", "VLC-D0061")], 11):
        when = DAY0 + timedelta(days=rnd.randint(1, 20), hours=rnd.randint(8, 17), minutes=rnd.randint(0, 59))
        read(x, when, rnd.choice(AGENTS), f"INC-{next(tickets)}", rnd.choice(["Disk moved to a new PC", "Recovery screen after a BIOS reset"]), rotate=False)
    # 4 reads with no ticket
    for x in rnd.sample([y for y in healthy if not y["reads"] and y["name"] != "VLC-L0031"], 4):
        when = DAY0 + timedelta(days=rnd.randint(2, 27), hours=rnd.randint(8, 19), minutes=rnd.randint(0, 59))
        read(x, when, rnd.choice(AGENTS + [f"carlos.ferrer@{DOMAIN}"]), "", "")
    # one admin account reads 23 keys in one afternoon, under a change for an export that nobody approved for this
    for j, x in enumerate(rnd.sample([y for y in healthy if y["site"] == "Madrid" and not y["reads"]], 23)):
        read(x, datetime(2026, 11, 20, 15, 2) + timedelta(minutes=3 * j + rnd.randint(0, 2)), BULK, "CHG-20114", "Key export for the asset audit")

    # ids for every key, in a stable order
    for x in devices:
        for k in sorted(x["keys"], key=lambda k: (k["created"], k["store"], k["vol"])):
            k["id"] = _uuid(rnd)
    # 31 keys of 12 devices that left the inventory (retired laptops, rebuilt desktops under new names)
    orphans = []
    for j in range(12):
        name = f"{rnd.choice(['MAD-L', 'VLC-L', 'MAD-D', 'OPO-D'])}{9001 + j:04d}" if j < 9 else f"FAB-OLD-{j - 8:02d}"
        dev_id = _uuid(rnd) if not name.startswith("FAB-OLD") else ""
        for _ in range(2 if j < 7 else 3 if j < 11 else 4):
            orphans.append({"device": name, "device_id": dev_id, "id": _uuid(rnd), "created": datetime(2023, 3, 1) + timedelta(days=rnd.randint(0, 900)),
                            "store": "AD" if name.startswith(("MAD-D", "OPO-D", "FAB-OLD")) else "Entra"})
    return {"devices": devices, "reads": sorted(reads, key=lambda r: r["time"]), "orphans": orphans}


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    w = build(random.Random(67))
    devs, vols, keys = [], [], []
    for x in w["devices"]:
        devs.append([x["name"], x["id"], {"Entra": "Microsoft Entra joined", "Hybrid": "Microsoft Entra hybrid joined"}[x["join"]], x["user"], x["site"],
                     x["model"], x["own"], "Windows", _t(x["sync"]), "" if x["os"] is None else "true" if x["os"] == "FullyEncrypted" else "false"])
        if x["own"] == "Corporate" and not x.get("no_volume"):
            rep = x["sync"] - timedelta(minutes=5)
            vols.append([x["name"], "C:", "OperatingSystem", x["os"], x["method"], x["prot"], "+".join(x["protectors"]), _t(rep)])
            if x["fixed"]:
                vols.append([x["name"], "D:", "FixedData", x["fixed"]["status"], x["fixed"]["method"], "On" if x["fixed"]["method"] else "Off",
                             "ExternalKey+RecoveryPassword" if x["fixed"]["method"] else "", _t(rep)])
        for k in sorted(x["keys"], key=lambda k: (k["created"], k["store"], k["vol"])):
            keys.append([x["name"], x["id"] if k["store"] == "Entra" else "", k["id"], _t(k["created"]),
                         "operatingSystemVolume" if k["vol"] == "OS" else "fixedDataVolume", "Entra ID" if k["store"] == "Entra" else "AD"])
    for k in w["orphans"]:
        keys.append([k["device"], k["device_id"] if k["store"] == "Entra" else "", k["id"], _t(k["created"]), "operatingSystemVolume",
                     "Entra ID" if k["store"] == "Entra" else "AD"])
    reads = [[_t(r["time"]), r["key"]["id"], r["x"]["name"], r["actor"], r["ticket"], r["reason"]] for r in w["reads"]]
    _csv(folder / "devices.csv", ["Device", "DeviceId", "JoinType", "User", "Site", "Model", "Ownership", "OS", "LastSync", "Encrypted"], devs)
    _csv(folder / "volumes.csv", ["Device", "Volume", "Type", "Status", "Method", "Protection", "Protectors", "Reported"], vols)
    _csv(folder / "keys.csv", ["Device", "DeviceId", "KeyId", "Created", "Volume", "Store"], sorted(keys, key=lambda k: (k[0], k[3], k[2])))
    _csv(folder / "reads.csv", ["Time", "KeyId", "Device", "Actor", "Ticket", "Reason"], reads)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
