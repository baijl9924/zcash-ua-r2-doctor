"""Command-line interface for zcash-ua-r2-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .grpc_probe import run_full_probe
from .zip316 import lint_unified
from .zip320 import TexError, lint_tex, t1_to_tex, tex_to_t1
from .zip321 import lint_uri


def _print_result(data: dict, as_json: bool) -> int:
    if as_json:
        print(json.dumps(data, indent=2))
    else:
        valid = data.get("valid", True)
        print(f"STATUS: {'VALID' if valid else 'INVALID'}")
        for k in ("hrp", "kind", "revision", "network", "padding_ok", "roundtrip_matches", "equivalent_t1", "canonical_uri"):
            if k in data and data[k] is not None:
                print(f"  {k}: {data[k]}")
        for item in data.get("items", []):
            meta = f" {item['metadata']}" if item.get("metadata") else ""
            print(f"  ITEM {item['typecode_hex']} ({item['name']}): {item['length']} bytes{meta}")
        for pay in data.get("payments", []):
            print(f"  PAYMENT[{pay['index']}]: {pay['address_type']} amount={pay['amount']} memo_bytes={pay['memo_len_bytes']}")
        for issue in data.get("issues", []):
            print(f"  [{issue['severity'].upper()}] {issue['code']}: {issue['message']}")
    return 0 if data.get("valid", True) else 1


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="zcash-ua-doctor",
        description="Zero-dependency ZIP-316 (R0 & R2/PQ), ZIP-320 TEX, ZIP-321 URI linter and NU8 gRPC parity probe.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_lint = sub.add_parser("lint", help="Lint a ZIP-316 UA/UFVK/UIVK, ZIP-320 TEX address, or ZIP-321 URI")
    p_lint.add_argument("value", help="Address, viewing key, or zcash: payment URI")
    p_lint.add_argument("--network", choices=["mainnet", "testnet", "regtest"], default=None)
    p_lint.add_argument("--height", type=int, default=None, help="Current chain height for 0xE0 expiry check")
    p_lint.add_argument("--time", type=int, default=None, help="Current Unix time for 0xE1 expiry check")
    p_lint.add_argument("--json", action="store_true", help="Emit JSON output")

    p_tex = sub.add_parser("tex", help="Convert between transparent P2PKH t1/tm and ZIP-320 TEX address")
    p_tex.add_argument("address", help="t1/tm or tex1/textest1 address")
    p_tex.add_argument("--json", action="store_true")

    p_probe = sub.add_parser("probe", help="Probe live public Zcash gRPC endpoints and reference APIs")
    p_probe.add_argument("--timeout", type=float, default=6.0)
    p_probe.add_argument("--json", action="store_true", help="Emit JSON report")

    args = parser.parse_args(argv)

    if args.cmd == "lint":
        val = args.value.strip()
        if val.lower().startswith("zcash:"):
            return _print_result(lint_uri(val).to_dict(), args.json)
        if val.lower().startswith(("tex1", "textest1", "texregtest1")):
            return _print_result(lint_tex(val, expected_network=args.network).to_dict(), args.json)
        return _print_result(
            lint_unified(val, expected_network=args.network, current_height=args.height, current_time=args.time).to_dict(),
            args.json,
        )

    if args.cmd == "tex":
        addr = args.address.strip()
        try:
            if addr.lower().startswith(("tex1", "textest1", "texregtest1")):
                out = {"input": addr, "output": tex_to_t1(addr), "direction": "tex_to_t1", "valid": True}
            else:
                out = {"input": addr, "output": t1_to_tex(addr), "direction": "t1_to_tex", "valid": True}
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(out["output"])
            return 0
        except TexError as exc:
            err = {"input": addr, "valid": False, "code": exc.code, "error": str(exc)}
            if args.json:
                print(json.dumps(err, indent=2))
            else:
                print(f"ERROR [{exc.code}]: {exc}", file=sys.stderr)
            return 1

    if args.cmd == "probe":
        report = run_full_probe(timeout=args.timeout)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"NU tip: {report['reference_tip']} | branch: {report['active_consensus_branch']} "
                f"({report['active_upgrade']}) | mainnet: {report['mainnet_ok']}/{report['mainnet_total']} online | "
                f"PQ-ready: {report['mainnet_pq_ready']}"
            )
            for ep in report["endpoints"]:
                if ep["ok"]:
                    print(
                        f"  OK  {ep['host']}:{ep['port']} [{ep['network']}] h={ep['block_height']} "
                        f"lag={ep['lag_blocks']} branch={ep['consensus_branch_id']} "
                        f"lat={ep['latency_ms']}ms vendor={ep['vendor']} sub={ep['zcashd_subversion']} "
                        f"pqT={ep['pq_transparent_support']} pqC={ep['pq_compact_support']}"
                    )
                else:
                    print(f"  ERR {ep['host']}:{ep['port']} [{ep['network']}] {ep['error']}")
        return 0 if report["mainnet_ok"] > 0 else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
