"""Outputs: report.html (score and tiles, decisions, every finding by area, the models that asked for their keys, the key
reads of the period and every device), key-pack.md (one page for the endpoint and security review) and the CSVs:
devices-review, reads, models, findings and actions."""
from __future__ import annotations

import csv
import html
from pathlib import Path

from .checks import AREAS, Review, pl, summary
from .model import FILES, Data

e = html.escape


def write_csv(path: Path, rows: list[dict], header: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=header, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows([{k: ("" if r.get(k) is None else r.get(k)) for k in header} for r in rows])


def _when(x) -> str:
    return "" if not x else f"{x:%a %d %b %Y}"


def write_findings(rv: Review, path: Path) -> None:
    write_csv(path, [{"severity": f.severity, "area": AREAS[f.area], "code": f.code, "subject": f.subject, "finding": f.text, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "action": f.action} for f in rv.findings],
              ["severity", "area", "code", "subject", "finding", "owner", "due", "action"])


def write_actions(rv: Review, path: Path) -> None:
    write_csv(path, [{"ref": f"A{n:03d}", "severity": f.severity, "action": f.action, "subject": f.subject, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "done": ""} for n, f in enumerate(rv.findings, 1)],
              ["ref", "severity", "action", "subject", "owner", "due", "done"])


def _trend(d: Data, rv: Review) -> str:
    p = d.settings.previous_score
    if p is None:
        return ""
    diff = round(rv.score - p, 1)
    return f"{'+' if diff >= 0 else ''}{diff} points on the last review ({p} %)"


def _period(d: Data, rv: Review) -> str:
    return f"{rv.start:%d %b} to {d.settings.review:%d %b %Y}"


def pack_md(d: Data, rv: Review, title: str) -> str:
    sm = summary(d, rv)
    out = [f"# {title}", "", f"Review of {d.settings.review:%a %d %b %Y} · {_period(d, rv)} · {sm['devices']} corporate Windows devices · "
           f"{sm['keys']} recovery keys · {pl(sm['reads'], 'key read')}", "",
           f"**Result: {rv.status}** · devices with no finding **{rv.score} %** ({sm['healthy']} of {sm['devices']})"
           + (f" · {_trend(d, rv)}" if _trend(d, rv) else ""), "", "## Decisions", ""]
    out += [f"{n}. **{x['decision']}** — {x['detail']} · {x['owner']} · by {_when(x['due'])}" for n, x in enumerate(rv.decisions, 1)] or ["None this time."]
    out += ["", "## Red findings", ""]
    out += [f"- **{f.code}** · {f.subject}: {f.text} → {f.action} · {f.owner}" for f in rv.findings if f.severity == "RED"] or ["None."]
    out += ["", "## Amber findings", ""]
    out += [f"- **{f.code}** · {f.subject}: {f.text.split(': ')[0]}" for f in rv.findings if f.severity == "AMBER"] or ["None."]
    out += ["", "## Models that asked for their keys", "", "| Model | Devices | Key reads | Devices read | Busiest week |", "|---|---:|---:|---:|---|"]
    out += [f"| {x['model']} | {x['devices']} | {x['reads']} | {x['devices_read']} | {x['busiest_week']} |" for x in rv.models[:8]]
    out += ["", "## Headlines", "",
            f"- {pl(sm['devices'] - sm['healthy'], 'device')} with at least one finding.",
            f"- {pl(sm['no_key'], 'encrypted device')} with no recovery key anywhere; {pl(sm['not_encrypted'], 'device')} with the system drive not encrypted.",
            f"- {pl(sm['reads'], 'key read')} in the period; {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}."]
    out += ["", "## Sources", ""] + [f"- {FILES[k]} ({k}): {v} rows" for k, v in d.sources.items()]
    out += ["", "## Notes", "", "- Only corporate Windows devices are in scope; personal devices are counted in the sources and left out.",
            "- Keys are matched to devices by Entra device ID, then by name. The review reads key IDs and dates only, never the keys.",
            "- The limits are this organisation's own (settings.json). Every finding and action: findings.csv and actions.csv.", ""]
    return "\n".join(out)


CSS = """
:root{--bg:#f2eee6;--card:#fbf8f3;--ink:#0e1a24;--muted:#5d6670;--line:#e2dccf;--ok:#1e7a4c;--warn:#a46200;--bad:#b42318;--track:#e8e2d6}
@media (prefers-color-scheme:dark){:root{--bg:#0e1a24;--card:#142331;--ink:#f2eee6;--muted:#a9b3bb;--line:#24364a;--ok:#4cc38a;
--warn:#f0a83a;--bad:#f2685c;--track:#2b333b}}
*{box-sizing:border-box}body{border-top:4px solid #c4672b}h1{font-weight:800;letter-spacing:-.025em;text-transform:uppercase;line-height:1.05}h1::before{content:"IGG · IT Ops toolkit";display:block;font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:#c4672b;margin-bottom:10px}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 18px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 12px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:24px;white-space:nowrap}
.overall{display:inline-block;margin-top:14px;padding:6px 14px;border-radius:99px;font-weight:700;border:2px solid currentColor}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}tr:last-child td{border-bottom:0}.wrap{overflow-x:auto}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.pill{display:inline-block;white-space:nowrap;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid currentColor}
.red{color:var(--bad)}.amber{color:var(--warn)}.green{color:var(--ok)}.grey{color:var(--muted)}td.fix{font-size:13px;color:var(--muted);min-width:200px;max-width:340px}
.bar{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--track);vertical-align:middle;margin-right:8px;overflow:hidden}
.code{white-space:nowrap;font-size:13px}.subj{min-width:120px;overflow-wrap:normal}.bar i{display:block;height:100%}.brk{overflow-wrap:anywhere;word-break:break-word}footer{margin-top:40px;font-size:13px}
"""
COLOUR = {"RED": "red", "AMBER": "amber", "GREEN": "green", "yes": "green", "no": "red"}


def _pill(x: str) -> str:
    return f"<span class='pill {COLOUR.get(x, 'grey')}'>{e(x)}</span>"


def _table(head: list[str], rows: list[str], empty: str = "Nothing to show.") -> str:
    if not rows:
        rows = [f"<tr><td colspan='{len(head)}'>{e(empty)}</td></tr>"]
    return "<div class='wrap'><table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" + "".join(rows) + "</table></div>"


def render_html(d: Data, rv: Review, title: str) -> str:
    s, sm = d.settings, summary(d, rv)
    h = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{e(title)}</h1><p class='muted'>Review of {s.review:%a %d %b %Y %H:%M} · {e(_period(d, rv))} · "
         + ", ".join(f"{FILES[k]} ({v})" for k, v in d.sources.items()) + "</p>",
         f"<span class='overall {rv.status.lower()}'>{rv.status} · {rv.score} % of devices with no finding</span>"
         + (f" <span class='muted'>{e(_trend(d, rv))}</span>" if _trend(d, rv) else ""), "<div class='tiles'>"]
    tiles = [("Devices", sm["devices"]), ("No finding", sm["healthy"]), ("No recovery key", sm["no_key"]), ("Not encrypted", sm["not_encrypted"]),
             ("Recovery keys", sm["keys"]), ("Key reads", sm["reads"]), ("Red findings", sm["red"]), ("Amber findings", sm["amber"]), ("Decisions", sm["decisions"])]
    h += [f"<div class='tile'><span class='muted'>{e(k)}</span><b>{e(str(v))}</b></div>" for k, v in tiles] + ["</div>"]
    h.append("<h2>Decisions</h2>")
    h.append(_table(["Decision", "Detail", "Owner", "Due"], [f"<tr><td><b>{e(x['decision'])}</b></td><td class='brk'>{e(x['detail'])}</td>"
                    f"<td>{e(x['owner'])}</td><td class='num'>{e(_when(x['due']))}</td></tr>" for x in rv.decisions], "No decisions this time."))
    for area, label in AREAS.items():
        fs = [f for f in rv.findings if f.area == area]
        h.append(f"<h2>{e(label)} <span class='muted'>({len(fs)})</span></h2>")
        h.append(_table(["", "Code", "Subject", "Finding", "Action", "Owner", "Due"], [f"<tr><td>{_pill(f.severity)}</td><td class='code'>{e(f.code)}</td>"
                        f"<td class='subj'><b>{e(f.subject)}</b></td><td class='brk'>{e(f.text)}</td><td class='fix'>{e(f.action)}</td><td>{e(f.owner)}</td>"
                        f"<td class='num'>{e(_when(f.due))}</td></tr>" for f in fs], "Nothing to report."))
    h.append("<h2>Models that asked for their keys</h2>")
    h.append(_table(["Model", "Devices", "Key reads", "Devices read", "Busiest week"],
                    [f"<tr><td><b>{e(x['model'])}</b></td><td class='num'>{x['devices']}</td><td class='num'>{x['reads']}</td><td class='num'>{x['devices_read']}</td>"
                     f"<td>{e(x['busiest_week'])}</td></tr>" for x in rv.models], "No key reads in the period."))
    h.append("<h2>Key reads of the period</h2>")
    h.append(_table(["When", "Device", "Read by", "Ticket", "Reason"],
                    [f"<tr><td class='num'>{e(x['time'])}</td><td><b>{e(x['device'])}</b></td><td class='brk'>{e(x['actor'] or '—')}</td>"
                     f"<td>{e(x['ticket'] or '—')}</td><td class='brk muted'>{e(x['reason'])}</td></tr>" for x in rv.reads], "No key reads in the period."))
    h.append("<h2>Every device with a finding</h2>")
    h.append(_table(["Device", "Join", "System drive", "Protection", "Keys (Entra / AD)", "Reads", "Findings"],
                    [f"<tr><td><b>{e(x['device'])}</b><br><span class='muted'>{e(x['site'])} · {e(x['model'])}</span></td><td>{e(x['join'])}</td>"
                     f"<td>{e(x['os_drive'])}{('<br><span class=muted>' + e(x['method']) + '</span>') if x['method'] else ''}</td><td>{e(x['protection'] or '—')}</td>"
                     f"<td class='num'>{x['keys_entra']} / {x['keys_ad']}</td><td class='num'>{x['reads']}</td><td class='brk'>{e(x['findings'])}</td></tr>"
                     for x in rv.devices if x["findings"]], "Every device is clean."))
    h.append(f"<p class='muted'>{pl(sm['healthy'], 'device')} with no finding are listed in devices-review.csv.</p>")
    h.append("<footer class='muted'>Only corporate Windows devices are in scope. Keys are matched to devices by Entra device ID, then by name; the review reads "
             "key IDs and dates only, never the keys. The limits are this organisation's own (settings.json).</footer></main></body></html>")
    return "\n".join(h)
