"""Pure-stdlib HTTP/2 gRPC GetLightdInfo probe + multi-source Zcash NU8 parity checks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import socket
import ssl
import struct
import time
from typing import Any, Optional
import urllib.error
import urllib.request

DEFAULT_GRPC_SERVERS: list[tuple[str, int, str]] = [
    ("na.zec.rocks", 443, "mainnet"),
    ("eu.zec.rocks", 443, "mainnet"),
    ("ap.zec.rocks", 443, "mainnet"),
    ("sa.zec.rocks", 443, "mainnet"),
    ("zec.rocks", 443, "mainnet"),
    ("zero.zec.rocks", 443, "mainnet"),
    ("lightwalletd.mainnet.cipherscan.app", 443, "mainnet"),
    ("zec-node.cakewallet.com", 443, "mainnet"),
    ("us.zec.stardust.rest", 443, "mainnet"),
    ("eu.zec.stardust.rest", 443, "mainnet"),
    ("l.ombie.cash", 443, "mainnet"),
    ("lwd.z0n.jp", 443, "mainnet"),
    ("lwd.bunny-zec.xyz", 443, "mainnet"),
    ("lwd.zcashexplorer.app", 9067, "mainnet"),
    ("zcash.rotko.net", 443, "mainnet"),
    ("testnet.zec.rocks", 443, "testnet"),
]

# Reference consensus branch IDs from ZcashFoundation/zebra network_upgrade.rs and api.zcashinfo.com
KNOWN_UPGRADES = [
    {"name": "NU5", "height": 1687104, "branch_id": "c2d6d0b4"},
    {"name": "NU6", "height": 2726400, "branch_id": "c8e71055"},
    {"name": "NU6.1", "height": 3146400, "branch_id": "4dec4df0"},
    {"name": "NU6.2", "height": 3364600, "branch_id": "5437f330"},
    {"name": "NU6.3 (Ironwood)", "height": 3428143, "branch_id": "37a5165b"},
    {"name": "NU7", "height": 3543405, "branch_id": "77190ad9"},
    {"name": "NU8", "height": 3685000, "branch_id": "42e13092"},
]
BRANCH_TO_NAME = {u["branch_id"]: u["name"] for u in KNOWN_UPGRADES}


def _hpack_str(s: str) -> bytes:
    b = s.encode("ascii")
    if len(b) >= 127:
        raise ValueError("HPACK string exceeds single-byte length encoding")
    return bytes([len(b)]) + b


def _h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + struct.pack("!BBI", ftype, flags, stream_id & 0x7FFFFFFF) + payload


def _read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while offset < len(buf):
        byte = buf[offset]
        offset += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, offset
        shift += 7
    raise ValueError("Truncated protobuf varint")


def decode_lightd_info_proto(buf: bytes) -> dict[str, Any]:
    """Decode walletrpc.LightdInfo protobuf without external protobuf dependencies."""
    names = {
        1: "version",
        2: "vendor",
        3: "taddr_support",
        4: "chain_name",
        5: "sapling_activation_height",
        6: "consensus_branch_id",
        7: "block_height",
        8: "git_commit",
        9: "branch",
        10: "build_date",
        11: "build_user",
        12: "estimated_height",
        13: "zcashd_build",
        14: "zcashd_subversion",
        15: "donation_address",
        16: "upgrade_name",
        17: "upgrade_height",
        18: "lightwallet_protocol_version",
        19: "pq_transparent_support",
        20: "pq_compact_support",
    }
    bool_fields = {3, 19, 20}
    out: dict[str, Any] = {}
    i = 0
    while i < len(buf):
        tag, i = _read_varint(buf, i)
        field_num, wire_type = tag >> 3, tag & 7
        key = names.get(field_num, f"field_{field_num}")
        if wire_type == 0:
            val, i = _read_varint(buf, i)
            out[key] = bool(val) if field_num in bool_fields else val
        elif wire_type == 2:
            ln, i = _read_varint(buf, i)
            raw = buf[i : i + ln]
            i += ln
            out[key] = raw.decode("utf-8", "replace")
        elif wire_type == 1:
            i += 8
        elif wire_type == 5:
            i += 4
        else:
            break
    return out


def decode_block_id_proto(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    i = 0
    while i < len(buf):
        tag, i = _read_varint(buf, i)
        field_num, wire_type = tag >> 3, tag & 7
        if field_num == 1 and wire_type == 0:
            val, i = _read_varint(buf, i)
            out["height"] = val
        elif field_num == 2 and wire_type == 2:
            ln, i = _read_varint(buf, i)
            # lightwallet-protocol stores block hash little-endian; reverse for explorer display
            out["hash"] = buf[i : i + ln][::-1].hex()
            i += ln
        elif wire_type == 0:
            _, i = _read_varint(buf, i)
        elif wire_type == 2:
            ln, i = _read_varint(buf, i)
            i += ln
        else:
            break
    return out


def _grpc_unary_call(host: str, port: int, path: str, timeout: float = 6.0) -> tuple[bytes, dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    t0 = time.monotonic()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            ss.settimeout(timeout)
            alpn = ss.selected_alpn_protocol()
            if alpn != "h2":
                raise RuntimeError(f"Server did not negotiate HTTP/2 (alpn={alpn})")
            cert = ss.getpeercert()
            tls_info = {
                "tls_version": ss.version(),
                "alpn": alpn,
                "cert_not_after": cert.get("notAfter") if cert else None,
            }
            authority = host if port == 443 else f"{host}:{port}"
            hdr_block = b"".join(
                [
                    b"\x83",  # :method POST
                    b"\x87",  # :scheme https
                    b"\x01" + _hpack_str(authority),
                    b"\x04" + _hpack_str(path),
                    b"\x00" + _hpack_str("content-type") + _hpack_str("application/grpc"),
                    b"\x00" + _hpack_str("te") + _hpack_str("trailers"),
                    b"\x00" + _hpack_str("user-agent") + _hpack_str("zcash-ua-r2-doctor/0.1"),
                ]
            )
            preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            ss.sendall(
                preface
                + _h2_frame(4, 0, 0, struct.pack("!HI", 2, 0))  # ENABLE_PUSH=0
                + _h2_frame(1, 0x04, 1, hdr_block)  # END_HEADERS
                + _h2_frame(0, 0x01, 1, b"\x00\x00\x00\x00\x00")  # empty protobuf + END_STREAM
            )
            buf = b""
            data_chunks: list[bytes] = []
            done = False
            while not done:
                chunk = ss.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= 9:
                    ln = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + ln:
                        break
                    ft, fl = buf[3], buf[4]
                    sid = struct.unpack("!I", buf[5:9])[0] & 0x7FFFFFFF
                    payload = buf[9 : 9 + ln]
                    buf = buf[9 + ln :]
                    if ft == 4 and (fl & 1) == 0:
                        ss.sendall(_h2_frame(4, 1, 0, b""))
                    elif ft == 6 and (fl & 1) == 0:
                        ss.sendall(_h2_frame(6, 1, 0, payload))
                    elif ft == 0 and sid == 1:
                        data_chunks.append(payload)
                        if fl & 1:
                            done = True
                            break
                    elif ft == 1 and sid == 1 and (fl & 1):
                        done = True
                        break
                    elif ft == 3 and sid == 1:
                        raise RuntimeError(f"gRPC RST_STREAM: {payload.hex()}")
                    elif ft == 7:
                        raise RuntimeError(f"HTTP/2 GOAWAY: {payload[:8].hex()}")
            raw = b"".join(data_chunks)
            if len(raw) < 5:
                raise RuntimeError("Empty gRPC response body")
            msg_len = struct.unpack("!I", raw[1:5])[0]
            if len(raw) < 5 + msg_len:
                raise RuntimeError("Truncated gRPC message frame")
            tls_info["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
            return raw[5 : 5 + msg_len], tls_info


@dataclass
class EndpointResult:
    host: str
    port: int
    network: str
    ok: bool
    latency_ms: Optional[float] = None
    tls_version: Optional[str] = None
    cert_not_after: Optional[str] = None
    version: Optional[str] = None
    vendor: Optional[str] = None
    chain_name: Optional[str] = None
    consensus_branch_id: Optional[str] = None
    upgrade_name: Optional[str] = None
    block_height: Optional[int] = None
    zcashd_subversion: Optional[str] = None
    protocol_version: Optional[str] = None
    pq_transparent_support: Optional[bool] = None
    pq_compact_support: Optional[bool] = None
    lag_blocks: Optional[int] = None
    status: str = "error"
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def probe_grpc_endpoint(host: str, port: int = 443, network: str = "mainnet", timeout: float = 6.0) -> EndpointResult:
    try:
        raw_pb, tls_info = _grpc_unary_call(
            host,
            port,
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo",
            timeout=timeout,
        )
        info = decode_lightd_info_proto(raw_pb)
        branch = info.get("consensus_branch_id")
        return EndpointResult(
            host=host,
            port=port,
            network=network,
            ok=True,
            latency_ms=tls_info.get("latency_ms"),
            tls_version=tls_info.get("tls_version"),
            cert_not_after=tls_info.get("cert_not_after"),
            version=info.get("version"),
            vendor=info.get("vendor"),
            chain_name=info.get("chain_name"),
            consensus_branch_id=branch,
            upgrade_name=BRANCH_TO_NAME.get(branch, "unknown") if branch else None,
            block_height=info.get("block_height"),
            zcashd_subversion=info.get("zcashd_subversion"),
            protocol_version=info.get("lightwallet_protocol_version"),
            pq_transparent_support=info.get("pq_transparent_support"),
            pq_compact_support=info.get("pq_compact_support"),
            status="ok",
        )
    except Exception as exc:
        return EndpointResult(
            host=host,
            port=port,
            network=network,
            ok=False,
            status="unreachable",
            error=f"{type(exc).__name__}: {exc}",
        )


def _fetch_json(url: str, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "zcash-ua-r2-doctor/0.1", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_reference_sources(timeout: float = 10.0) -> dict[str, Any]:
    sources: list[dict[str, Any]] = []
    pools: dict[str, Any] = {}
    upgrades: list[dict[str, Any]] = KNOWN_UPGRADES

    # Source 1: Zcash Info API
    try:
        info = _fetch_json("https://api.zcashinfo.com/api/v1/info", timeout)
        cp = _fetch_json("https://api.zcashinfo.com/api/v1/coin-pools", timeout)
        total_zat = cp.get("total_supply_zatoshis", 0) or 1
        pools = {
            "transparent_zec": round(cp.get("transparent_zatoshis", 0) / 1e8, 2),
            "sprout_zec": round(cp.get("sprout_zatoshis", 0) / 1e8, 2),
            "sapling_zec": round(cp.get("sapling_zatoshis", 0) / 1e8, 2),
            "orchard_zec": round(cp.get("orchard_zatoshis", 0) / 1e8, 2),
            "ironwood_zec": round(cp.get("ironwood_zatoshis", 0) / 1e8, 2),
            "lockbox_zec": round(cp.get("lockbox_zatoshis", 0) / 1e8, 2),
            "fdldf_zec": round(cp.get("fdldf_zatoshis", 0) / 1e8, 2),
            "total_supply_zec": round(total_zat / 1e8, 2),
            "shielded_zec": round(
                (
                    cp.get("sprout_zatoshis", 0)
                    + cp.get("sapling_zatoshis", 0)
                    + cp.get("orchard_zatoshis", 0)
                    + cp.get("ironwood_zatoshis", 0)
                )
                / 1e8,
                2,
            ),
        }
        pools["shielded_pct"] = round(pools["shielded_zec"] / pools["total_supply_zec"] * 100, 2) if pools["total_supply_zec"] else 0.0
        if info.get("upgrades"):
            upgrades = info["upgrades"]
        sources.append(
            {
                "name": "zcashinfo.com",
                "ok": True,
                "height": info.get("best_block"),
                "best_block_hash": info.get("best_block_hash"),
                "target_block_spacing_secs": info.get("target_block_spacing_secs"),
                "status": info.get("status"),
            }
        )
    except Exception as exc:
        sources.append({"name": "zcashinfo.com", "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    # Source 2: Blockchair API
    try:
        bc = _fetch_json("https://api.blockchair.com/zcash/stats", timeout).get("data", {})
        sources.append(
            {
                "name": "blockchair.com",
                "ok": True,
                "height": bc.get("best_block_height"),
                "best_block_hash": bc.get("best_block_hash"),
                "best_block_time": bc.get("best_block_time"),
                "blocks_24h": bc.get("blocks_24h"),
                "mempool_transactions": bc.get("mempool_transactions"),
            }
        )
    except Exception as exc:
        sources.append({"name": "blockchair.com", "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    # Source 3: OpenZcash API
    try:
        oz = _fetch_json("https://openzcash.org/api/network", timeout)
        core = oz.get("core", {})
        sources.append(
            {
                "name": "openzcash.org",
                "ok": True,
                "height": core.get("height"),
                "target_block_spacing_secs": core.get("targetBlockSeconds"),
                "avg_block_seconds": round(core.get("averageBlockSeconds", 0), 2) if core.get("averageBlockSeconds") else None,
                "shielded_pct": round(core.get("shieldedPercent", 0), 2) if core.get("shieldedPercent") else None,
            }
        )
    except Exception as exc:
        sources.append({"name": "openzcash.org", "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    return {"sources": sources, "pools": pools, "upgrades": upgrades}


def run_full_probe(
    servers: Optional[list[tuple[str, int, str]]] = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    target_servers = servers if servers is not None else DEFAULT_GRPC_SERVERS
    results: list[EndpointResult] = []
    for host, port, net in target_servers:
        results.append(probe_grpc_endpoint(host, port, net, timeout=timeout))

    refs = fetch_reference_sources(timeout=10.0)
    mainnet_heights = [r.block_height for r in results if r.ok and r.network == "mainnet" and r.block_height]
    ref_heights = [s["height"] for s in refs["sources"] if s.get("ok") and s.get("height")]
    all_mainnet = mainnet_heights + ref_heights
    reference_tip = max(all_mainnet) if all_mainnet else 0

    for r in results:
        if r.ok and r.network == "mainnet" and r.block_height is not None:
            r.lag_blocks = reference_tip - r.block_height
            if r.lag_blocks <= 3:
                r.status = "synced"
            elif r.lag_blocks <= 30:
                r.status = "lagging"
            else:
                r.status = "stale"
        elif r.ok and r.network == "testnet":
            r.status = "synced"

    # Consensus branch ID check across mainnet servers
    mainnet_branches = sorted({r.consensus_branch_id for r in results if r.ok and r.network == "mainnet" and r.consensus_branch_id})
    active_branch = mainnet_branches[0] if len(mainnet_branches) == 1 else (mainnet_branches[0] if mainnet_branches else "unknown")

    # PQ capability summary
    pq_ready = sum(
        1 for r in results if r.ok and r.network == "mainnet" and r.pq_transparent_support and r.pq_compact_support
    )
    mainnet_ok = sum(1 for r in results if r.ok and r.network == "mainnet")
    mainnet_total = sum(1 for r in results if r.network == "mainnet")
    max_skew = max((r.lag_blocks or 0) for r in results if r.ok and r.network == "mainnet") if mainnet_ok else 0

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reference_tip": reference_tip,
        "active_consensus_branch": active_branch,
        "active_upgrade": BRANCH_TO_NAME.get(active_branch, "unknown"),
        "branch_agreement": len(mainnet_branches) == 1,
        "observed_branches": mainnet_branches,
        "mainnet_ok": mainnet_ok,
        "mainnet_total": mainnet_total,
        "mainnet_pq_ready": pq_ready,
        "max_mainnet_lag_blocks": max_skew,
        "endpoints": [r.to_dict() for r in results],
        "reference_sources": refs["sources"],
        "pools": refs["pools"],
        "upgrades": refs["upgrades"],
    }
