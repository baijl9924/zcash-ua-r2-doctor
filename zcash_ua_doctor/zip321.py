"""Strict ZIP-321 payment URI parser, linter, and canonical round-trip builder."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import re
from typing import Any, Optional
from urllib.parse import quote, unquote

from .base58check import Base58Error, b58decode_check
from .bech32m import Bech32Error, bech32_decode
from .zip316 import HRP_INFO, Issue, TYPE_P2PKH, TYPE_P2SH, lint_unified
from .zip320 import TEX_HRPS, lint_tex

MAX_ZEC = Decimal("21000000")
MAX_MEMO_BYTES = 512

PARAM_INDEX_RE = re.compile(r"^[1-9][0-9]{0,3}$")
AMOUNT_RE = re.compile(r"^[0-9]+(?:\.[0-9]{1,8})?$")
BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
PARAM_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+-]*$")
QCHAR_RE = re.compile(r"^(?:[A-Za-z0-9._~:/@!$'()*+,;-]|%[0-9A-Fa-f]{2})*$")
ADDR_CHARS_RE = re.compile(r"^[A-Za-z0-9]+$")


class Zip321Error(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Payment:
    index: Optional[int]
    address: str
    address_type: str = "unknown"
    amount: Optional[str] = None
    memo_raw_b64u: Optional[str] = None
    memo_bytes: Optional[bytes] = None
    memo_text: Optional[str] = None
    label: Optional[str] = None
    message: Optional[str] = None
    asset: Optional[str] = None
    extra_params: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "address": self.address,
            "address_type": self.address_type,
            "amount": self.amount,
            "memo_raw_b64u": self.memo_raw_b64u,
            "memo_len_bytes": len(self.memo_bytes) if self.memo_bytes is not None else None,
            "memo_text": self.memo_text,
            "label": self.label,
            "message": self.message,
            "asset": self.asset,
            "extra_params": self.extra_params,
        }


@dataclass
class ParsedURI:
    raw: str
    payments: list[Payment] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    canonical_uri: Optional[str] = None

    @property
    def valid(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "valid": self.valid,
            "canonical_uri": self.canonical_uri,
            "payments": [p.to_dict() for p in self.payments],
            "issues": [i.to_dict() for i in self.issues],
        }


def _decode_b64url_unpadded(val: str) -> bytes:
    if not BASE64URL_RE.match(val):
        raise Zip321Error("INVALID_BASE64URL", "Memo/asset must use unpadded base64url (no '+', '/', or '=')")
    if len(val) % 4 == 1:
        raise Zip321Error("INVALID_BASE64URL_LEN", f"Invalid unpadded base64url length {len(val)}")
    padded = val + "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _classify_address(addr: str, issues: list[Issue], p_label: str) -> str:
    lower = addr.lower()
    if lower.startswith(("u1", "utest1", "uregtest1", "zu1", "zutest1", "zuregtest1", "tu1", "tutest1", "turegtest1")):
        res = lint_unified(addr)
        if not res.valid:
            first = next(i for i in res.issues if i.severity == "error")
            issues.append(Issue("error", f"BAD_UA_{first.code}", f"{p_label}: invalid ZIP-316 address ({first.message})"))
            return "invalid_ua"
        if res.kind == "ua_zu":
            return "ua_zu"
        has_t = any(it.typecode in (TYPE_P2PKH, TYPE_P2SH) for it in res.items)
        return "ua_tu_mixed" if res.revision == 2 else ("ua_r0_mixed" if has_t else "ua_r0_shielded")
    if lower.startswith(("tex1", "textest1", "texregtest1")):
        res = lint_tex(addr)
        if not res.valid:
            first = next(i for i in res.issues if i.severity == "error")
            issues.append(Issue("error", f"BAD_TEX_{first.code}", f"{p_label}: invalid ZIP-320 TEX address ({first.message})"))
            return "invalid_tex"
        return "tex"
    if lower.startswith(("zs1", "ztestsapling1", "zregtestsapling1")):
        try:
            hrp, _words, _spec = bech32_decode(addr)
            if hrp not in ("zs", "ztestsapling", "zregtestsapling"):
                raise Bech32Error("BAD_SAPLING_HRP", f"Unexpected Sapling HRP {hrp!r}")
            return "sapling"
        except Bech32Error as exc:
            issues.append(Issue("error", f"BAD_SAPLING_{exc.code}", f"{p_label}: invalid Sapling address ({exc})"))
            return "invalid_sapling"
    if addr.startswith(("t1", "t3", "tm", "t2")):
        try:
            payload = b58decode_check(addr)
            if len(payload) != 22:
                raise Base58Error("BAD_TADDR_LEN", f"Expected 22-byte payload, got {len(payload)}")
            return "transparent"
        except Base58Error as exc:
            issues.append(Issue("error", f"BAD_TADDR_{exc.code}", f"{p_label}: invalid transparent address ({exc})"))
            return "invalid_transparent"
    issues.append(Issue("error", "UNKNOWN_ADDRESS_FORMAT", f"{p_label}: unrecognized Zcash address format"))
    return "unknown"


def _encode_qchar(val: str) -> str:
    return quote(val, safe="!$'()*+,;:@-._~")


def build_uri(payments: list[Payment]) -> str:
    if not payments:
        raise Zip321Error("NO_PAYMENTS", "Cannot build ZIP-321 URI without at least one payment")
    if len(payments) == 1 and payments[0].index is None:
        p = payments[0]
        parts: list[str] = []
        if p.amount is not None:
            parts.append(f"amount={p.amount}")
        if p.memo_raw_b64u is not None:
            parts.append(f"memo={p.memo_raw_b64u}")
        if p.label is not None:
            parts.append(f"label={_encode_qchar(p.label)}")
        if p.message is not None:
            parts.append(f"message={_encode_qchar(p.message)}")
        if p.asset is not None:
            parts.append(f"req-asset={p.asset}")
        for k, v in sorted(p.extra_params.items()):
            parts.append(f"{k}={_encode_qchar(v)}")
        return f"zcash:{p.address}" + (f"?{'&'.join(parts)}" if parts else "")

    parts = []
    for pos, p in enumerate(payments, start=1):
        idx_suffix = "" if (p.index is None and pos == 1 and len(payments) > 1 and False) else (f".{p.index}" if p.index is not None else f".{pos}")
        parts.append(f"address{idx_suffix}={p.address}")
        if p.amount is not None:
            parts.append(f"amount{idx_suffix}={p.amount}")
        if p.memo_raw_b64u is not None:
            parts.append(f"memo{idx_suffix}={p.memo_raw_b64u}")
        if p.label is not None:
            parts.append(f"label{idx_suffix}={_encode_qchar(p.label)}")
        if p.message is not None:
            parts.append(f"message{idx_suffix}={_encode_qchar(p.message)}")
        if p.asset is not None:
            parts.append(f"req-asset{idx_suffix}={p.asset}")
        for k, v in sorted(p.extra_params.items()):
            parts.append(f"{k}{idx_suffix}={_encode_qchar(v)}")
    return f"zcash:?{'&'.join(parts)}"


def lint_uri(uri: str) -> ParsedURI:
    raw = uri.strip()
    issues: list[Issue] = []

    if not raw.lower().startswith("zcash:"):
        return ParsedURI(raw=raw, issues=[Issue("error", "BAD_SCHEME", "ZIP-321 URI must start with 'zcash:'")])
    if not raw.startswith("zcash:"):
        issues.append(Issue("warning", "UPPERCASE_SCHEME", "Scheme should use lowercase 'zcash:'"))

    body = raw[6:]
    if "?" in body:
        addr_part, query = body.split("?", 1)
        if "?" in query:
            issues.append(Issue("error", "EXTRA_QUESTION_MARK", "ZIP-321 URI contains unencoded '?' inside query string"))
    else:
        addr_part, query = body, ""

    grouped: dict[Optional[int], dict[str, str]] = {}
    seen_param_keys: set[str] = set()

    if addr_part:
        if not ADDR_CHARS_RE.match(addr_part):
            issues.append(Issue("error", "INVALID_HIER_ADDR", "URI path address contains invalid characters"))
        grouped.setdefault(None, {})["address"] = addr_part
    elif not query:
        issues.append(Issue("error", "EMPTY_URI", "ZIP-321 URI contains neither an address nor query parameters"))

    if query:
        for pair in query.split("&"):
            if pair == "":
                continue
            if "=" not in pair:
                key_raw, val_raw = pair, ""
            else:
                key_raw, val_raw = pair.split("=", 1)
            if key_raw in seen_param_keys:
                issues.append(Issue("error", "DUPLICATE_PARAM", f"Duplicate parameter {key_raw!r}"))
                continue
            seen_param_keys.add(key_raw)

            if "." in key_raw:
                base_name, idx_str = key_raw.split(".", 1)
                if not PARAM_INDEX_RE.match(idx_str):
                    issues.append(
                        Issue(
                            "error",
                            "INVALID_PARAM_INDEX",
                            f"Invalid paramindex {idx_str!r} on {key_raw!r} (no leading zeros, range 1..9999)",
                        )
                    )
                    continue
                idx: Optional[int] = int(idx_str)
            else:
                base_name, idx = key_raw, None

            if not PARAM_NAME_RE.match(base_name):
                issues.append(Issue("error", "INVALID_PARAM_NAME", f"Invalid parameter name {base_name!r}"))
                continue

            if base_name == "address" and idx is None and addr_part:
                issues.append(Issue("error", "DUPLICATE_ADDRESS_ZERO", "Cannot specify both path address and unindexed address= parameter"))
                continue

            if base_name.startswith("req-") and base_name != "req-asset":
                issues.append(
                    Issue(
                        "error",
                        "UNKNOWN_REQUIRED_PARAM",
                        f"Unknown required parameter {base_name!r}; ZIP-321 requires rejecting unsupported req-* parameters",
                    )
                )

            if base_name in ("label", "message") or base_name not in ("address", "amount", "memo", "req-asset"):
                if not QCHAR_RE.match(val_raw):
                    issues.append(Issue("error", "INVALID_QCHAR", f"Parameter {key_raw!r} contains disallowed character or malformed percent-encoding"))
            elif base_name == "address":
                if not ADDR_CHARS_RE.match(val_raw):
                    issues.append(Issue("error", "INVALID_ADDRESS_PARAM", f"Parameter {key_raw!r} contains invalid address characters"))
            elif base_name == "amount":
                if not AMOUNT_RE.match(val_raw):
                    issues.append(Issue("error", "INVALID_AMOUNT_SYNTAX", f"Amount {val_raw!r} fails ZIP-321 decimal grammar (max 8 decimal places)"))
                else:
                    try:
                        dec = Decimal(val_raw)
                        if dec <= 0:
                            issues.append(Issue("error", "NON_POSITIVE_AMOUNT", f"Amount {val_raw!r} must be greater than 0"))
                        elif dec > MAX_ZEC:
                            issues.append(Issue("error", "AMOUNT_OVER_SUPPLY", f"Amount {val_raw!r} exceeds 21,000,000 ZEC supply cap"))
                    except InvalidOperation:
                        issues.append(Issue("error", "INVALID_AMOUNT_SYNTAX", f"Unparseable amount {val_raw!r}"))
            elif base_name in ("memo", "req-asset"):
                if "%" in val_raw:
                    issues.append(Issue("error", "PCT_ENCODED_BASE64URL", f"{key_raw!r} must not be percent-encoded"))

            grouped.setdefault(idx, {})[base_name] = val_raw

    payments: list[Payment] = []
    ordered_keys = sorted(grouped.keys(), key=lambda k: (-1 if k is None else k))
    for idx in ordered_keys:
        fields = grouped[idx]
        p_label = "payment" if idx is None else f"payment.{idx}"
        if "address" not in fields:
            issues.append(Issue("error", "MISSING_ADDRESS", f"{p_label} specifies parameters without an address"))
            continue
        addr = fields["address"]
        addr_type = _classify_address(addr, issues, p_label)
        memo_raw = fields.get("memo")
        memo_bytes: Optional[bytes] = None
        memo_text: Optional[str] = None
        if memo_raw is not None:
            if addr_type in ("transparent", "tex"):
                issues.append(
                    Issue(
                        "error",
                        "MEMO_ON_TRANSPARENT",
                        f"{p_label}: ZIP-321 forbids memo on transparent/TEX address ({addr_type})",
                    )
                )
            try:
                memo_bytes = _decode_b64url_unpadded(memo_raw)
                if len(memo_bytes) > MAX_MEMO_BYTES:
                    issues.append(
                        Issue(
                            "error",
                            "MEMO_TOO_LONG",
                            f"{p_label}: decoded memo is {len(memo_bytes)} bytes (ZIP-321 max is {MAX_MEMO_BYTES})",
                        )
                    )
                try:
                    memo_text = memo_bytes.rstrip(b"\x00").decode("utf-8")
                except UnicodeDecodeError:
                    memo_text = None
                    issues.append(Issue("info", "MEMO_BINARY", f"{p_label}: memo is valid binary (non-UTF-8) payload"))
            except Zip321Error as exc:
                issues.append(Issue("error", exc.code, f"{p_label}: {exc}"))

        extra = {
            k: unquote(v)
            for k, v in fields.items()
            if k not in ("address", "amount", "memo", "label", "message", "req-asset")
        }
        payments.append(
            Payment(
                index=idx,
                address=addr,
                address_type=addr_type,
                amount=fields.get("amount"),
                memo_raw_b64u=memo_raw,
                memo_bytes=memo_bytes,
                memo_text=memo_text,
                label=unquote(fields["label"]) if "label" in fields else None,
                message=unquote(fields["message"]) if "message" in fields else None,
                asset=fields.get("req-asset"),
                extra_params=extra,
            )
        )

    if not payments and not any(i.severity == "error" for i in issues):
        issues.append(Issue("error", "NO_PAYMENTS", "No valid payment records found in URI"))

    canonical: Optional[str] = None
    if not any(i.severity == "error" for i in issues):
        canonical = build_uri(payments)

    return ParsedURI(raw=raw, payments=payments, issues=issues, canonical_uri=canonical)


def parse_uri(uri: str) -> ParsedURI:
    res = lint_uri(uri)
    if not res.valid:
        err = next(i for i in res.issues if i.severity == "error")
        raise Zip321Error(err.code, err.message)
    return res
