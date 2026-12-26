"""ZIP-320 Transparent-Source-Only (TEX) address encoder, decoder, and t1 converter."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .base58check import Base58Error, b58decode_check, b58encode_check
from .bech32m import Bech32Error, Encoding, bech32_decode, bech32_encode, convertbits
from .zip316 import Issue

TEX_HRPS = {
    "tex": "mainnet",
    "textest": "testnet",
    "texregtest": "regtest",
}
T1_PREFIXES = {
    b"\x1c\xb8": "mainnet",
    b"\x1d\x25": "testnet",
}
NETWORK_TO_TEX_HRP = {v: k for k, v in TEX_HRPS.items()}
NETWORK_TO_T1_PREFIX = {v: k for k, v in T1_PREFIXES.items()}


class TexError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class DecodedTex:
    raw: str
    hrp: str
    network: str
    p2pkh_bytes: Optional[bytes] = None
    equivalent_t1: Optional[str] = None
    issues: list[Issue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "valid": self.valid,
            "hrp": self.hrp,
            "network": self.network,
            "p2pkh_hex": self.p2pkh_bytes.hex() if self.p2pkh_bytes else None,
            "equivalent_t1": self.equivalent_t1,
            "issues": [i.to_dict() for i in self.issues],
        }


def encode_tex(p2pkh_bytes: bytes, network: str = "mainnet") -> str:
    if len(p2pkh_bytes) != 20:
        raise TexError("INVALID_P2PKH_LENGTH", f"TEX requires 20-byte P2PKH hash, got {len(p2pkh_bytes)}")
    hrp = NETWORK_TO_TEX_HRP.get(network)
    if not hrp:
        raise TexError("UNKNOWN_NETWORK", f"Unsupported network: {network!r}")
    return bech32_encode(hrp, list(convertbits(p2pkh_bytes, 8, 5, True)), Encoding.BECH32M)


def decode_tex(tex_addr: str, expected_hrp: Optional[str] = None) -> bytes:
    res = lint_tex(tex_addr, expected_network=TEX_HRPS.get(expected_hrp) if expected_hrp else None)
    if expected_hrp and res.hrp != expected_hrp:
        raise TexError("HRP_MISMATCH", f"Expected HRP {expected_hrp!r}, got {res.hrp!r}")
    if not res.valid or res.p2pkh_bytes is None:
        err = next(i for i in res.issues if i.severity == "error")
        raise TexError(err.code, err.message)
    return res.p2pkh_bytes


def t1_to_tex(t1_addr: str) -> str:
    try:
        payload = b58decode_check(t1_addr.strip())
    except Base58Error as exc:
        raise TexError(exc.code, str(exc)) from exc
    if len(payload) != 22:
        raise TexError("INVALID_TADDR_LENGTH", f"Expected 22-byte Base58Check payload, got {len(payload)}")
    prefix, p2pkh = payload[:2], payload[2:]
    network = T1_PREFIXES.get(prefix)
    if network is None:
        raise TexError("NOT_P2PKH_TADDR", f"Address prefix {prefix.hex()} is not a P2PKH t1/tm address")
    return encode_tex(p2pkh, network)


def tex_to_t1(tex_addr: str) -> str:
    p2pkh = decode_tex(tex_addr)
    hrp = tex_addr.strip().lower().rsplit("1", 1)[0]
    network = TEX_HRPS[hrp]
    prefix = NETWORK_TO_T1_PREFIX.get(network)
    if prefix is None:
        raise TexError("NO_T1_PREFIX", f"No t1 Base58Check prefix mapped for {network}")
    return b58encode_check(prefix + p2pkh)


def lint_tex(tex_addr: str, *, expected_network: Optional[str] = None) -> DecodedTex:
    raw = tex_addr.strip()
    issues: list[Issue] = []
    try:
        hrp, words, spec = bech32_decode(raw)
    except Bech32Error as exc:
        return DecodedTex(raw=raw, hrp="", network="unknown", issues=[Issue("error", exc.code, str(exc))])

    if spec != Encoding.BECH32M:
        issues.append(Issue("error", "NOT_BECH32M", "ZIP-320 TEX addresses must use Bech32m, not legacy Bech32"))
    network = TEX_HRPS.get(hrp, "unknown")
    if network == "unknown":
        issues.append(Issue("error", "UNKNOWN_TEX_HRP", f"Unrecognized TEX HRP {hrp!r}"))
        return DecodedTex(raw=raw, hrp=hrp, network=network, issues=issues)
    if expected_network and network != expected_network:
        issues.append(Issue("error", "NETWORK_MISMATCH", f"Expected {expected_network}, got {network}"))

    try:
        p2pkh = convertbits(words, 5, 8, False)
    except Bech32Error as exc:
        issues.append(Issue("error", exc.code, str(exc)))
        return DecodedTex(raw=raw, hrp=hrp, network=network, issues=issues)

    if len(p2pkh) != 20:
        issues.append(Issue("error", "INVALID_P2PKH_LENGTH", f"ZIP-320 payload must be 20 bytes, got {len(p2pkh)}"))
        return DecodedTex(raw=raw, hrp=hrp, network=network, issues=issues)

    eq_t1: Optional[str] = None
    if network in NETWORK_TO_T1_PREFIX:
        eq_t1 = b58encode_check(NETWORK_TO_T1_PREFIX[network] + p2pkh)
    issues.append(
        Issue(
            "info",
            "TEX_TRANSPARENT_ONLY",
            "ZIP-320 TEX addresses only accept funds directly from transparent sources (typically exchanges).",
        )
    )
    return DecodedTex(raw=raw, hrp=hrp, network=network, p2pkh_bytes=p2pkh, equivalent_t1=eq_t1, issues=issues)
