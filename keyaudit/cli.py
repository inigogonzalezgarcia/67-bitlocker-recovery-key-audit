"""Command line: `demo` writes the fictional Fabrikam Engineering data to sample_data/ and builds the outputs; `review`
runs on your own files."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report, simulate
from .checks import pl, review, summary
from .model import load

OUTPUTS = ("report.html", "key-pack.md", "devices-review.csv", "reads.csv", "models.csv", "findings.csv", "actions.csv")


def run(data: Path, out: Path, title: str | None = None) -> dict:
    d = load(data)
    rv = review(d)
    title = title or f"{d.settings.organisation} · BitLocker recovery key audit"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(report.render_html(d, rv, title), encoding="utf-8")
    (out / "key-pack.md").write_text(report.pack_md(d, rv, title), encoding="utf-8")
    report.write_csv(out / "devices-review.csv", rv.devices, ["device", "site", "join", "model", "user", "os_drive", "method", "protection", "protectors",
                                                              "keys_entra", "keys_ad", "newest_key", "reads", "last_sync", "findings"])
    report.write_csv(out / "reads.csv", rv.reads, ["time", "device", "actor", "ticket", "reason"])
    report.write_csv(out / "models.csv", rv.models, ["model", "devices", "reads", "devices_read", "busiest_week"])
    report.write_findings(rv, out / "findings.csv")
    report.write_actions(rv, out / "actions.csv")
    return summary(d, rv)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="keyaudit", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    dm = sub.add_parser("demo", help="write the fictional data to sample_data/ and build the outputs")
    dm.add_argument("--data", type=Path, default=Path("sample_data"))
    dm.add_argument("--out", type=Path, default=Path("output"))
    rv = sub.add_parser("review", help="build the outputs from your own files")
    rv.add_argument("data", type=Path, help="folder with devices.csv and optionally volumes.csv, keys.csv and reads.csv")
    rv.add_argument("--out", type=Path, default=Path("output"))
    rv.add_argument("--title", help="title of the report and the pack")
    a = p.parse_args(argv)
    try:
        if a.cmd == "demo":
            simulate.write(a.data)
            sm = run(a.data, a.out)
        else:
            sm = run(a.data, a.out, a.title)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{sm['status']}: {sm['score']} % of devices with no finding ({sm['healthy']} of {sm['devices']}), {sm['no_key']} encrypted with no recovery key, "
          f"{sm['not_encrypted']} not encrypted, {pl(sm['reads'], 'key read')}, {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}")
    print(f"outputs in {a.out}/: {', '.join(OUTPUTS)}")
    return 0
