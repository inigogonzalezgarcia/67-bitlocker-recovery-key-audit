"""The review. First the drives: corporate Windows devices whose system drive is not encrypted, encrypted with
protection suspended, or encrypted with a weaker method than the policy asks for, and fixed data drives left
unencrypted. Then the recovery keys: encrypted devices with no key backed up anywhere, hybrid devices whose key is only in
Active Directory, devices with a pile of old keys, and keys of devices that are no longer managed. Then the reads: keys
read and never rotated, devices that keep asking for their key, a model that starts asking all at once (a BIOS or firmware
rollout), reads with no ticket and people who read many keys. Then devices that stopped reporting. Each finding has a
severity, an owner and a due date; a score; decisions."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import Data, key_name

AREAS = {"encryption": "Encryption", "keys": "Recovery keys", "reads": "Recoveries and key reads", "reporting": "Reporting"}
SEV = {"RED": 0, "AMBER": 1}
DEVICE_CODES = ("NOT-ENCRYPTED", "PROTECTION-OFF", "WEAK-METHOD", "FIXED-NOT-ENCRYPTED", "NO-KEY", "AD-ONLY", "DUPLICATE-KEYS", "NOT-ROTATED",
                "REPEATED-RECOVERY", "NO-REPORT")


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    devices: list[dict] = field(default_factory=list)
    reads: list[dict] = field(default_factory=list)
    models: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    start: datetime | None = None
    score: float = 0.0
    status: str = "GREEN"
    in_scope: int = 0


def pl(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def _m(name: str) -> str:
    """XtsAes256 -> XTS-AES 256, Aes128 -> AES-CBC 128"""
    if name.startswith("XtsAes"):
        return f"XTS-AES {name[6:]}"
    if name.startswith("Aes"):
        return f"AES-CBC {name[3:]}"
    return name or "unknown"


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    rv.start = s.review - timedelta(days=s.days)
    today = s.review.date()

    def add(f: Finding):
        f.due = f.due or datetime.combine(today + timedelta(days=6 if f.severity == "RED" else 24), time(17, 0))
        rv.findings.append(f)

    scope = [x for x in d.devices if x.corporate and x.windows]
    rv.in_scope = len(scope)
    by_name = {key_name(x.name): x for x in d.devices}
    by_id = {x.id: x for x in d.devices if x.id}

    vols = defaultdict(list)
    for v in d.volumes:
        vols[key_name(v.device)].append(v)

    # keys to devices: by Entra device ID first, then by name
    keys = defaultdict(list)
    orphans = []
    for k in d.keys:
        dev = by_id.get(k.device_id) if k.device_id else None
        dev = dev or (by_name.get(key_name(k.device)) if k.device else None)
        if dev:
            keys[key_name(dev.name)].append(k)
        else:
            orphans.append(k)
    key_by_id = {k.key_id: k for k in d.keys}

    # reads to devices; a person who read many keys in one day (an export, a script) is not a recovery, so those reads are
    # left out of the repeated-recovery and model checks and reported on their own
    reads = defaultdict(list)
    period_reads = [r for r in d.reads if rv.start <= r.time <= s.review]
    per_day = Counter((r.actor or "unknown", r.time.date()) for r in period_reads)
    bulk = {a for (a, _), n in per_day.items() if n > s.burst_reads}
    for r in period_reads:
        k = key_by_id.get(r.key_id)
        name = key_name(r.device) if r.device else ""
        if k:
            dev = by_id.get(k.device_id) or by_name.get(key_name(k.device))
            name = key_name(dev.name) if dev else key_name(k.device)
        r.device = r.device or (by_name[name].name if name in by_name else name)
        reads[name].append(r)

    bad = defaultdict(set)
    groups = defaultdict(list)          # code -> [(device, note)]
    have_volumes = bool(d.volumes)
    for x in scope:
        n = key_name(x.name)
        vs = vols.get(n, [])
        os_v = next((v for v in vs if v.kind == "OS"), None)
        ks = [k for k in keys.get(n, []) if k.volume == "OS"]
        last_report = max((v.reported for v in vs if v.reported), default=None)
        stale_sync = x.last_sync and (s.review - x.last_sync).days > s.stale_days
        stale_rep = have_volumes and (not os_v or (last_report and (s.review - last_report).days > s.stale_days))
        if stale_sync or stale_rep:
            bad[n].add("NO-REPORT")
            seen = x.last_sync if stale_sync else last_report
            groups["NO-REPORT"].append((x, f"last {'sync' if stale_sync else 'report'} {seen:%d %b}" if seen else "never reported"))
        encrypted = os_v.encrypted if os_v else x.encrypted
        if os_v and not os_v.encrypted or not os_v and x.encrypted is False:
            bad[n].add("NOT-ENCRYPTED")
            groups["NOT-ENCRYPTED"].append((x, os_v.status if os_v and os_v.status else "not encrypted"))
        if os_v and os_v.encrypted and not os_v.protected:
            bad[n].add("PROTECTION-OFF")
            groups["PROTECTION-OFF"].append((x, f"reported {os_v.reported:%d %b}" if os_v.reported else ""))
        for v in vs:
            if v.kind in ("OS", "Fixed") and v.encrypted and v.method and s.required_method and v.method != s.required_method:
                bad[n].add("WEAK-METHOD")
                groups["WEAK-METHOD"].append((x, f"{v.volume} {_m(v.method)}"))
            if v.kind == "Fixed" and not v.encrypted:
                bad[n].add("FIXED-NOT-ENCRYPTED")
                groups["FIXED-NOT-ENCRYPTED"].append((x, f"{v.volume} {v.status or 'not encrypted'}"))
        if encrypted and not ks:
            bad[n].add("NO-KEY")
            no_pw = os_v and os_v.protectors and not any("recovery" in p.lower() or "numerical" in p.lower() for p in os_v.protectors)
            groups["NO-KEY"].append((x, "no recovery password on the drive" if no_pw else ""))
        if x.join == "Hybrid" and ks and all(k.store == "AD" for k in ks):
            bad[n].add("AD-ONLY")
            groups["AD-ONLY"].append((x, pl(len(ks), "key")))
        if len(ks) > s.max_keys:
            bad[n].add("DUPLICATE-KEYS")
            groups["DUPLICATE-KEYS"].append((x, pl(len(ks), "key")))
        rs = reads.get(n, [])
        for r in rs:
            newer = [k for k in ks if k.created and k.created > r.time]
            if not newer and (s.review - r.time).days >= s.rotate_days:
                bad[n].add("NOT-ROTATED")
                groups["NOT-ROTATED"].append((x, f"read {r.time:%d %b}"))
                break
        recov = [r for r in rs if (r.actor or "unknown") not in bulk]
        if len(recov) >= s.repeat_reads:
            rs = recov
            bad[n].add("REPEATED-RECOVERY")
            add(Finding("REPEATED-RECOVERY", "RED" if len(rs) >= 2 * s.repeat_reads else "AMBER", "reads", x.name,
                        f"Its recovery key was read {len(rs)} times in {s.days} days ({_list(f'{r.time:%d %b}' for r in rs)}); {x.model or 'unknown model'}, "
                        f"{x.user or 'no primary user'}, {x.site or 'no site'}",
                        own["endpoint"], None, "Find out what makes it ask (a dock, a BIOS setting, the TPM, a boot order change) before the next time"))
        ks_all = keys.get(n, [])
        newest = max((k.created for k in ks), default=None)
        rv.devices.append({"device": x.name, "site": x.site, "join": x.join, "model": x.model, "user": x.user,
                           "os_drive": (os_v.status if os_v else ("Encrypted" if x.encrypted else "Not encrypted" if x.encrypted is False else "unknown")),
                           "method": _m(os_v.method) if os_v and os_v.method else "", "protection": os_v.protection if os_v else "",
                           "protectors": " + ".join(os_v.protectors) if os_v else "", "keys_entra": sum(k.store == "Entra" for k in ks_all),
                           "keys_ad": sum(k.store == "AD" for k in ks_all), "newest_key": f"{newest:%Y-%m-%d}" if newest else "", "reads": len(rs),
                           "last_sync": f"{x.last_sync:%Y-%m-%d}" if x.last_sync else ""})

    def names(code):
        return _list((f"{x.name} ({note})" if note else x.name for x, note in groups[code]), 8)

    # --- encryption
    if groups["NOT-ENCRYPTED"]:
        by_site = defaultdict(list)
        for x, note in groups["NOT-ENCRYPTED"]:
            by_site[x.site or "No site"].append((x, note))
        for site, xs in sorted(by_site.items()):
            add(Finding("NOT-ENCRYPTED", "RED", "encryption", site,
                        f"{pl(len(xs), 'corporate device')} with the system drive not encrypted: " + _list((f"{x.name} ({note})" if note else x.name for x, note in xs), 8),
                        own["endpoint"], None, "Check why the policy did not apply (TPM off or missing, WinRE disabled, a conflicting policy) and encrypt it"))
    if groups["PROTECTION-OFF"]:
        add(Finding("PROTECTION-OFF", "RED", "encryption", "Protection suspended",
                    f"{pl(len(groups['PROTECTION-OFF']), 'device')} encrypted with protection suspended, so the disk opens without the TPM check: " + names("PROTECTION-OFF"),
                    own["endpoint"], None, "Resume protection (Resume-BitLocker -MountPoint C:) and find what suspended it: often a BIOS update that never rebooted"))
    if groups["WEAK-METHOD"]:
        add(Finding("WEAK-METHOD", "AMBER", "encryption", "Encryption method",
                    f"{pl(len(groups['WEAK-METHOD']), 'drive')} encrypted with a weaker method than the policy's {_m(s.required_method)}: " + names("WEAK-METHOD"),
                    own["endpoint"], None, "Re-encrypt at the next rebuild or replacement; a changed policy does not re-encrypt drives already encrypted"))
    if groups["FIXED-NOT-ENCRYPTED"]:
        add(Finding("FIXED-NOT-ENCRYPTED", "AMBER", "encryption", "Fixed data drives",
                    f"{pl(len(groups['FIXED-NOT-ENCRYPTED']), 'fixed data drive')} not encrypted on devices whose system drive is encrypted: " + names("FIXED-NOT-ENCRYPTED"),
                    own["endpoint"], None, "Turn on fixed drive encryption in the policy, with automatic unlock"))

    # --- recovery keys
    if groups["NO-KEY"]:
        by_join = defaultdict(list)
        for x, note in groups["NO-KEY"]:
            by_join[x.join or "Unknown join"].append((x, note))
        for join, xs in sorted(by_join.items()):
            where = {"Entra": "in Entra ID", "Hybrid": "in Entra ID or Active Directory", "AD": "in Active Directory"}.get(join, "anywhere")
            add(Finding("NO-KEY", "RED", "keys", f"{join} joined" if join in ("Entra", "Hybrid") else join,
                        f"{pl(len(xs), 'encrypted device')} with no recovery key {where}: if one asks for its key, the data on it is gone. "
                        + _list((f"{x.name} ({note})" if note else x.name for x, note in xs), 8),
                        own["endpoint"], datetime.combine(today + timedelta(days=1), time(17, 0)),
                        "Back the key up now (BackupToAAD-BitLockerKeyProtector or Backup-BitLockerKeyProtector), or add a recovery password first"))
    if groups["AD-ONLY"]:
        add(Finding("AD-ONLY", "AMBER", "keys", "Hybrid joined",
                    f"{pl(len(groups['AD-ONLY']), 'hybrid device')} whose recovery key is only in Active Directory, so the service desk cannot find it in Intune and "
                    f"the user cannot see it in the self-service portal: " + names("AD-ONLY"),
                    own["endpoint"], None, "Back up the key to Entra ID too (the policy setting, or BackupToAAD-BitLockerKeyProtector)"))
    if groups["DUPLICATE-KEYS"]:
        add(Finding("DUPLICATE-KEYS", "AMBER", "keys", "Old keys",
                    f"{pl(len(groups['DUPLICATE-KEYS']), 'device')} with more than {s.max_keys} system drive keys, most of them from earlier builds: " + names("DUPLICATE-KEYS"),
                    own["endpoint"], None, "Keep the current key; when a device is rebuilt, delete the old device object or its old keys"))
    if orphans:
        devs = Counter(k.device or k.device_id for k in orphans)
        old = min((k.created for k in orphans if k.created), default=None)
        add(Finding("ORPHAN-KEYS", "AMBER", "keys", "Devices no longer managed",
                    f"{pl(len(orphans), 'recovery key')} of {pl(len(devs), 'device')} that are not in the inventory (retired, sold or rebuilt under another name)"
                    + (f", the oldest from {old:%b %Y}" if old else "") + ": anyone with the right role can still read them. " + _list(sorted(devs), 8),
                    own["security"], None, "Confirm each device is gone, then delete its device object (and with it the keys) in Entra ID or AD"))

    # --- reads
    if groups["NOT-ROTATED"]:
        add(Finding("NOT-ROTATED", "AMBER", "reads", "Keys read and not rotated",
                    f"{pl(len(groups['NOT-ROTATED']), 'device')} whose recovery key was read more than {s.rotate_days} days ago and is still the same key: "
                    "whoever read it can still open the disk. " + names("NOT-ROTATED"),
                    own["security"], None, "Rotate the key from Intune (BitLocker key rotation) and turn on rotation after use in the policy"))
    models = defaultdict(list)
    for r in period_reads:
        x = by_name.get(key_name(r.device))
        if x and x.model and (r.actor or "unknown") not in bulk:
            models[x.model].append((r.time, x.name))
    for model, rs in sorted(models.items()):
        rs.sort()
        best = []
        for i, (t0, _) in enumerate(rs):
            window = [(t, n) for t, n in rs[i:] if t - t0 <= timedelta(days=7)]
            if len({n for _, n in window}) > len({n for _, n in best}):
                best = window
        devs = sorted({n for _, n in best})
        n_model = sum(1 for x in scope if x.model == model)
        rv.models.append({"model": model, "devices": n_model, "reads": len(rs), "devices_read": len({n for _, n in rs}),
                          "busiest_week": f"{best[0][0]:%d %b} to {best[-1][0]:%d %b}" if best else ""})
        if len(devs) >= s.model_devices and n_model and 100 * len(devs) / n_model >= s.model_share:
            add(Finding("MODEL-PATTERN", "RED", "reads", model,
                        f"{pl(len(devs), 'device')} of this model asked for their key between {best[0][0]:%a %d %b} and {best[-1][0]:%a %d %b} "
                        f"({len(best)} reads; {n_model} of the model in the fleet): something rolled out to the model, such as a BIOS or firmware update, "
                        "changes what the TPM measures. " + _list(devs, 8),
                        own["endpoint"], None, "Pause the rollout; suspend BitLocker for one reboot (Suspend-BitLocker -RebootCount 1) before the update"))
    rv.models.sort(key=lambda m: (-m["devices_read"], -m["reads"], m["model"]))
    ticketed = any(r.ticket for r in period_reads)
    if ticketed:
        missing = [r for r in period_reads if not r.ticket]
        if missing:
            add(Finding("NO-TICKET", "AMBER", "reads", "Key reads",
                        f"{pl(len(missing), 'key read')} with no ticket behind it, so nobody can say why the key was needed: "
                        + _list((f"{r.device} by {r.actor or 'unknown'} on {r.time:%d %b}" for r in missing), 6),
                        own["servicedesk"], None, "Ask the reader for the ticket; read keys only from a ticket, and say so in the procedure"))
    for actor in sorted(bulk):
        rs = [r for r in period_reads if (r.actor or "unknown") == actor]
        day, most = Counter(r.time.date() for r in rs).most_common(1)[0]
        add(Finding("BULK-READ", "RED" if most > 2 * s.burst_reads else "AMBER", "reads", actor,
                    f"Read {pl(most, 'recovery key')} on {day:%a %d %b}" + (f" ({len(rs)} in the period)" if len(rs) > most else "")
                    + f", for {pl(len({r.device for r in rs if r.time.date() == day}), 'device')}, under "
                    + _list(sorted({r.ticket or 'no ticket' for r in rs if r.time.date() == day}), 3),
                    own["security"], None, "Ask what it was for and check the keys were rotated; give key reading only to the roles that need it"))
    for r in period_reads:
        rv.reads.append({"time": f"{r.time:%Y-%m-%d %H:%M}", "device": r.device, "actor": r.actor, "ticket": r.ticket, "reason": r.reason})

    # --- reporting
    if groups["NO-REPORT"]:
        add(Finding("NO-REPORT", "AMBER", "reporting", "Devices not reporting",
                    f"{pl(len(groups['NO-REPORT']), 'device')} with no Intune sync or BitLocker report in over {s.stale_days} days, so their state above may be old: "
                    + names("NO-REPORT"),
                    own["servicedesk"], None, "Contact the user; retire the device if it is gone"))

    # --- score and decisions
    healthy = [x for x in scope if not bad[key_name(x.name)]]
    rv.score = round(100 * len(healthy) / len(scope), 1) if scope else 100.0
    for row in rv.devices:
        row["findings"] = " ".join(c for c in DEVICE_CODES if c in bad[key_name(row["device"])])

    def dec(t, detail, owner, due):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": due})

    def subjects(codes):
        return _list(dict.fromkeys(f.subject for f in rv.findings if f.code in codes))

    def counts(codes):
        return "; ".join(f.text.split(":")[0] for f in rv.findings if f.code in codes)
    soon = datetime.combine(today + timedelta(days=6), time(17, 0))
    if groups["NO-KEY"]:
        joins = Counter(x.join or "unknown" for x, _ in groups["NO-KEY"])
        dec("Back up the missing recovery keys", f"{pl(len(groups['NO-KEY']), 'encrypted device')} with no key anywhere ("
            + ", ".join(f"{v} {k if k == 'Entra' else k.lower()} joined" for k, v in sorted(joins.items())) + ")",
            own["endpoint"], datetime.combine(today + timedelta(days=1), time(17, 0)))
    if groups["NOT-ENCRYPTED"] or groups["PROTECTION-OFF"]:
        sites = Counter(x.site or "no site" for x, _ in groups["NOT-ENCRYPTED"])
        dec("Encrypt the devices that are not, and switch protection back on",
            "; ".join(t for t in (f"{pl(len(groups['NOT-ENCRYPTED']), 'device')} not encrypted ({', '.join(f'{k} {v}' for k, v in sorted(sites.items()))})"
                                  if groups["NOT-ENCRYPTED"] else "", f"{len(groups['PROTECTION-OFF'])} with protection suspended" if groups["PROTECTION-OFF"] else "") if t),
            own["endpoint"], soon)
    if any(f.code in ("MODEL-PATTERN", "REPEATED-RECOVERY") for f in rv.findings):
        dec("Find out what makes devices ask for their key", "; ".join(
            [f"{f.subject}: {f.text.split(' asked')[0]} in one week" for f in rv.findings if f.code == "MODEL-PATTERN"]
            + [f"{f.subject}: {f.text.split(' (')[0].replace('Its recovery key was read ', '')}" for f in rv.findings if f.code == "REPEATED-RECOVERY"]),
            own["endpoint"], soon)
    if any(f.code in ("NOT-ROTATED", "NO-TICKET", "BULK-READ") for f in rv.findings):
        dec("Rotate the keys that were read, and control who reads them", counts(("NOT-ROTATED", "NO-TICKET", "BULK-READ")), own["security"], soon + timedelta(days=7))
    if groups["NO-REPORT"]:
        dec("Get the silent devices reporting again", counts(("NO-REPORT",)), own["servicedesk"], soon + timedelta(days=7))
    if groups["WEAK-METHOD"] or groups["FIXED-NOT-ENCRYPTED"]:
        dec(f"Bring the drives up to {_m(s.required_method)} and encrypt the fixed drives", counts(("WEAK-METHOD", "FIXED-NOT-ENCRYPTED")), own["endpoint"],
            soon + timedelta(days=18))
    if any(f.code in ("ORPHAN-KEYS", "DUPLICATE-KEYS", "AD-ONLY") for f in rv.findings):
        dec("Tidy the key store: keys of retired devices, old keys and keys only in AD", counts(("ORPHAN-KEYS", "DUPLICATE-KEYS", "AD-ONLY")), own["security"],
            soon + timedelta(days=18))

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    rv.devices.sort(key=lambda r: (not r["findings"], r["site"], r["device"]))
    return rv


def summary(d: Data, rv: Review) -> dict:
    period = [r for r in d.reads if rv.start <= r.time <= d.settings.review]
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "devices": rv.in_scope,
            "healthy": sum(1 for x in rv.devices if not x["findings"]),
            "no_key": sum("NO-KEY" in x["findings"].split() for x in rv.devices),
            "not_encrypted": sum("NOT-ENCRYPTED" in x["findings"].split() for x in rv.devices),
            "keys": len(d.keys), "reads": len(period),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"),
            "decisions": len(rv.decisions)}

