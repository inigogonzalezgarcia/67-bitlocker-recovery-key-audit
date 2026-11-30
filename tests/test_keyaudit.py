import csv
import hashlib
import json
from pathlib import Path

from keyaudit import simulate
from keyaudit.checks import review
from keyaudit.cli import OUTPUTS, run
from keyaudit.model import join_type, load, method, parse_dt, volume_kind

REVIEW = "2026-11-30 09:00:00"
DH = ["Device", "DeviceId", "JoinType", "User", "Site", "Model", "Ownership", "OS", "LastSync", "Encrypted"]
VH = ["Device", "Volume", "Type", "Status", "Method", "Protection", "Protectors", "Reported"]
KH = ["Device", "DeviceId", "KeyId", "Created", "Volume", "Store"]
RH = ["Time", "KeyId", "Device", "Actor", "Ticket", "Reason"]


def dev(name, join="Microsoft Entra joined", model="Laptop A", site="Madrid", own="Corporate", sync="2026-11-29 10:00:00", enc="true"):
    return [name, f"id-{name}".lower(), join, f"{name.lower()}@example.org", site, model, own, "Windows", sync, enc]


def vol(name, status="FullyEncrypted", m="XtsAes256", prot="On", protectors="Tpm+RecoveryPassword", volume="C:", kind="OperatingSystem",
        reported="2026-11-29 10:00:00"):
    return [name, volume, kind, status, m, prot, protectors, reported]


def key(name, kid, created="2026-01-10 10:00:00", store="Entra ID", volume="operatingSystemVolume", by_id=True):
    return [name, f"id-{name}".lower() if by_id else "", kid, created, volume, store]


def write(folder: Path, devices, volumes=None, keys=None, reads=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    files = [("devices.csv", DH, devices)]
    for name, header, rows in (("volumes.csv", VH, volumes), ("keys.csv", KH, keys), ("reads.csv", RH, reads)):
        if rows is not None:
            files.append((name, header, rows))
    for name, header, rows in files:
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": REVIEW, **(settings or {})}), encoding="utf-8")
    return folder


def healthy(n: int):
    names = [f"PC{i:02d}" for i in range(n)]
    return [dev(x) for x in names], [vol(x) for x in names], [key(x, f"k-{x}") for x in names]


def codes(folder: Path) -> dict:
    return {(f.code, f.subject): f for f in review(load(folder)).findings}


def test_parsing_helpers():
    assert join_type("Microsoft Entra hybrid joined") == "Hybrid" and join_type("AzureAd") == "Entra" and join_type("ServerAd") == "Hybrid" and join_type("Domain joined") == "AD"
    assert method("XTS-AES 256") == "XtsAes256" and method("aes128") == "Aes128" and method("AesCbc128") == "Aes128"
    assert volume_kind("operatingSystemVolume") == "OS" and volume_kind("FixedData") == "Fixed" and volume_kind("removableDataVolume") == "Removable"
    assert parse_dt("2026-11-12T09:10:00.123Z").hour == 9 and parse_dt("2026-11-12T09:10:00+01:00").minute == 10


def test_healthy_devices_have_no_findings(tmp_path):
    d, v, k = healthy(4)
    rv = review(load(write(tmp_path, d, v, k, [])))
    assert rv.findings == [] and rv.score == 100.0 and rv.status == "GREEN"


def test_personal_and_non_windows_devices_are_out_of_scope(tmp_path):
    d, v, k = healthy(2)
    d += [dev("BYOD", own="Personal", enc="false")]
    rv = review(load(write(tmp_path, d, v, k)))
    assert rv.in_scope == 2 and rv.findings == []


def test_not_encrypted_and_protection_off(tmp_path):
    d, v, k = healthy(3)
    v[0] = vol("PC00", status="FullyDecrypted", m="", prot="Off", protectors="")
    v[1] = vol("PC01", prot="Off")
    f = codes(write(tmp_path, d, v, k))
    assert f[("NOT-ENCRYPTED", "Madrid")].severity == "RED" and "PC00 (FullyDecrypted)" in f[("NOT-ENCRYPTED", "Madrid")].text
    assert "PC01" in f[("PROTECTION-OFF", "Protection suspended")].text and ("NO-KEY", "Entra joined") not in f


def test_encrypted_with_no_key_anywhere(tmp_path):
    d, v, k = healthy(3)
    d[2] = dev("PC02", join="Microsoft Entra hybrid joined")
    v[2] = vol("PC02", protectors="Tpm")
    f = codes(write(tmp_path, d, v, k[:1]))
    e, h = f[("NO-KEY", "Entra joined")], f[("NO-KEY", "Hybrid joined")]
    assert e.severity == "RED" and "PC01" in e.text and e.due.day == 1
    assert "PC02 (no recovery password on the drive)" in h.text


def test_keys_match_by_device_id_then_by_name(tmp_path):
    d, v, _ = healthy(2)
    keys = [key("old-name", "k1"), ["pc01.corp.example", "", "k2", "2026-01-01", "operatingSystemVolume", "AD"]]
    keys[0][1] = "id-pc00"
    rv = review(load(write(tmp_path, d, v, keys)))
    assert rv.findings == [] and {x["device"]: (x["keys_entra"], x["keys_ad"]) for x in rv.devices} == {"PC00": (1, 0), "PC01": (0, 1)}


def test_weak_method_and_fixed_drive(tmp_path):
    d, v, k = healthy(3)
    v[0] = vol("PC00", m="XtsAes128")
    v += [vol("PC01", volume="D:", kind="FixedData", status="FullyDecrypted", m="", prot="Off"), vol("PC02", volume="D:", kind="FixedData", m="Aes128")]
    f = codes(write(tmp_path, d, v, k))
    assert "2 drives" in f[("WEAK-METHOD", "Encryption method")].text and "PC02 (D: AES-CBC 128)" in f[("WEAK-METHOD", "Encryption method")].text
    assert "PC01 (D: FullyDecrypted)" in f[("FIXED-NOT-ENCRYPTED", "Fixed data drives")].text


def test_keys_from_entra_and_ad_files_together(tmp_path):
    d, v, k = healthy(2)
    folder = write(tmp_path, d, v, k[:1])
    with (folder / "keys-ad.csv").open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows([KH, ["PC01", "", "k-ad", "2026-01-01 10:00:00", "", "AD"]])
    data = load(folder)
    assert len(data.keys) == 2 and data.sources["keys.csv"] == 2 and review(data).findings == []


def test_ad_only_duplicates_and_orphans(tmp_path):
    d, v, k = healthy(3)
    d[0] = dev("PC00", join="Microsoft Entra hybrid joined")
    k[0] = key("PC00", "k-ad", store="AD", by_id=False)
    k += [key("PC01", f"dup{i}", created=f"2025-0{i + 1}-01") for i in range(5)]
    k += [key("GONE-01", "o1", by_id=False), ["GONE-02", "id-gone", "o2", "2024-05-01", "operatingSystemVolume", "Entra ID"]]
    f = codes(write(tmp_path, d, v, k))
    assert "PC00" in f[("AD-ONLY", "Hybrid joined")].text
    assert "PC01 (6 keys)" in f[("DUPLICATE-KEYS", "Old keys")].text
    assert f[("ORPHAN-KEYS", "Devices no longer managed")].text.startswith("2 recovery keys of 2 devices")


def test_keys_read_and_not_rotated(tmp_path):
    d, v, k = healthy(3)
    k += [key("PC01", "k-new", created="2026-11-11 10:00:00")]
    reads = [["2026-11-10 09:00:00", "k-pc00", "", "a@example.org", "INC-1", ""], ["2026-11-10 09:00:00", "k-pc01", "", "a@example.org", "INC-2", ""],
             ["2026-11-28 09:00:00", "k-pc02", "", "a@example.org", "INC-3", ""]]
    f = codes(write(tmp_path, d, v, k, reads))
    t = f[("NOT-ROTATED", "Keys read and not rotated")].text
    assert "PC00 (read 10 Nov)" in t and "PC01" not in t and "PC02" not in t       # PC01 rotated, PC02 read two days ago


def test_repeated_recovery_and_model_pattern(tmp_path):
    d, v, k = healthy(10)
    for i in range(10):
        d[i][5] = "Laptop B" if i < 4 else "Laptop A"
    reads = [[f"2026-11-{12 + i % 3} 09:00:00", f"k-pc0{i}", "", "a@example.org", f"INC-{i}", ""] for i in range(4)]
    reads += [[f"2026-11-0{i + 1} 09:00:00", "k-pc05", "", "b@example.org", f"INC-9{i}", ""] for i in range(3)]
    f = codes(write(tmp_path, d, v, k, reads, {"model_share": 20}))
    assert f[("MODEL-PATTERN", "Laptop B")].severity == "RED" and "4 devices" in f[("MODEL-PATTERN", "Laptop B")].text
    assert ("MODEL-PATTERN", "Laptop A") not in f                         # one device of six, three times: not a pattern
    assert f[("REPEATED-RECOVERY", "PC05")].severity == "AMBER"


def test_bulk_reads_and_reads_with_no_ticket(tmp_path):
    d, v, k = healthy(8)
    reads = [[f"2026-11-20 15:0{i}:00", f"k-pc0{i}", "", "adm@example.org", "CHG-1", "export"] for i in range(7)]
    reads += [["2026-11-21 10:00:00", "k-pc07", "", "b@example.org", "", ""]]
    f = codes(write(tmp_path, d, v, k, reads, {"rotate_days": 30}))
    assert f[("BULK-READ", "adm@example.org")].severity == "AMBER" and "7 recovery keys on Fri 20 Nov" in f[("BULK-READ", "adm@example.org")].text
    assert f[("NO-TICKET", "Key reads")].text.startswith("1 key read") and not any(c[0] == "MODEL-PATTERN" for c in f)


def test_devices_not_reporting(tmp_path):
    d, v, k = healthy(3)
    d[0] = dev("PC00", sync="2026-10-01 10:00:00")
    f = codes(write(tmp_path, d, v[1:], k))
    t = f[("NO-REPORT", "Devices not reporting")].text
    assert "PC00 (last sync 01 Oct)" in t and "PC01" not in t and t.startswith("1 device")
    f = codes(write(tmp_path / "b", d[1:], v[2:], k))
    assert "PC01 (never reported)" in f[("NO-REPORT", "Devices not reporting")].text


def test_score_and_status(tmp_path):
    d, v, k = healthy(20)
    v[0] = vol("PC00", m="XtsAes128")
    rv = review(load(write(tmp_path, d, v, k)))
    assert rv.score == 95.0 and rv.status == "AMBER"
    rv = review(load(write(tmp_path / "r", d, v, k[1:])))
    assert rv.status == "RED"


def test_other_column_names_semicolons_and_missing_files(tmp_path):
    (tmp_path / "devices.csv").write_text("DeviceName;AzureADDeviceId;TrustType;IsEncrypted\nLAP-1;abc;AzureAd;False\n", encoding="utf-8")
    rv = review(load(tmp_path))
    assert rv.in_scope == 1 and [f.code for f in rv.findings] == ["NOT-ENCRYPTED"]
    (tmp_path / "devices.csv").unlink()
    try:
        load(tmp_path)
        assert False
    except FileNotFoundError as exc:
        assert "devices.csv" in str(exc)


def test_demo_end_to_end(tmp_path):
    sm = run(simulate.write(tmp_path / "data"), tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).exists()
    assert sm["status"] == "RED" and sm["score"] == 80.3 and (sm["devices"], sm["healthy"], sm["no_key"], sm["not_encrypted"]) == (412, 331, 9, 6)
    assert (sm["red"], sm["amber"], sm["decisions"], sm["reads"]) == (8, 9, 7, 64)
    pack = (tmp_path / "out" / "key-pack.md").read_text(encoding="utf-8")
    assert "**MODEL-PATTERN** · Lenovo ThinkPad T14 Gen 4" in pack and "VLC-D0033 (no recovery password on the drive)" in pack


def test_demo_is_deterministic(tmp_path):
    a, b = simulate.write(tmp_path / "a"), simulate.write(tmp_path / "b")
    for f in sorted(a.iterdir()):
        assert hashlib.sha256(f.read_bytes()).digest() == hashlib.sha256((b / f.name).read_bytes()).digest(), f.name
