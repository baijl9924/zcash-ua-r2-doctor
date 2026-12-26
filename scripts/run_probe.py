#!/usr/bin/env python3
"""Run live Zcash NU8 gRPC parity probe and write docs/data/status.json + history.csv."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from zcash_ua_doctor.grpc_probe import run_full_probe  # noqa: E402

OUT_DIR = ROOT / "docs" / "data"
STATUS_PATH = OUT_DIR / "status.json"
HISTORY_PATH = OUT_DIR / "history.csv"
MAX_HISTORY_ROWS = 720  # 30 days of hourly samples


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report = run_full_probe(timeout=6.0)
    STATUS_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    fieldnames = [
        "generated_at",
        "reference_tip",
        "active_consensus_branch",
        "active_upgrade",
        "mainnet_ok",
        "mainnet_total",
        "mainnet_pq_ready",
        "max_mainnet_lag_blocks",
        "shielded_pct",
        "ironwood_zec",
    ]
    rows: list[dict[str, object]] = []
    if HISTORY_PATH.exists():
        with HISTORY_PATH.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))

    pools = report.get("pools") or {}
    new_row = {
        "generated_at": report["generated_at"],
        "reference_tip": report["reference_tip"],
        "active_consensus_branch": report["active_consensus_branch"],
        "active_upgrade": report["active_upgrade"],
        "mainnet_ok": report["mainnet_ok"],
        "mainnet_total": report["mainnet_total"],
        "mainnet_pq_ready": report["mainnet_pq_ready"],
        "max_mainnet_lag_blocks": report["max_mainnet_lag_blocks"],
        "shielded_pct": pools.get("shielded_pct", ""),
        "ironwood_zec": pools.get("ironwood_zec", ""),
    }
    if not rows or rows[-1].get("generated_at") != new_row["generated_at"]:
        rows.append(new_row)
    rows = rows[-MAX_HISTORY_ROWS:]

    with HISTORY_PATH.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(
        f"Wrote {STATUS_PATH} (tip={report['reference_tip']}, "
        f"mainnet={report['mainnet_ok']}/{report['mainnet_total']}, "
        f"pq_ready={report['mainnet_pq_ready']}, rows={len(rows)})"
    )
    return 0 if report["mainnet_ok"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
