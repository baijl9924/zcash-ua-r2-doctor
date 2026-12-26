"""ZIP-316 (Revision 0 and Revision 2 / PQ / Metadata) Unified Address & Viewing Key codec and linter."""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
import time
from typing import Any, Optional

from .bech32m import Bech32Error, Encoding, bech32_decode, bech32_encode, convertbits
from .compactsize import CompactSizeError, parse_compact_size, write_compact_size
from .f4jumble import F4JumbleError, MAX_L_M, MIN_L_M, f4jumble, f4jumble_inv

TYPE_P2PKH = 0x00
TYPE_P2SH = 0x01
TYPE_SAPLING = 0x02
TYPE_ORCHARD = 0x03
TYPE_PQ_TRANSPARENT_F0 = 0x04

TYPE_VK_BIRTHDAY = 0xC0
TYPE_SEED_FINGERPRINT = 0xC1
TYPE_KEY_DERIVATION_PATHS = 0xC2

TYPE_EXPIRY_HEIGHT = 0xE0
TYPE_EXPIRY_TIME = 0xE1
TYPE_PQ_INDEX_MAPPING = 0xE2

METADATA_MIN = 0xC0
METADATA_MAX = 0xFC
MUST_UNDERSTAND_MIN = 0xE0
MUST_UNDERSTAND_MAX = 0xFC
EXPERIMENTAL_MIN = 0xFFFA
EXPERIMENTAL_MAX = 0xFFFF

TYPE_NAMES: dict[int, str] = {
    TYPE_P2PKH: "Transparent P2PKH",
    TYPE_P2SH: "Transparent P2SH",
    TYPE_SAPLING: "Sapling",
    TYPE_ORCHARD: "Orchard",
    TYPE_PQ_TRANSPARENT_F0: "PQ Transparent (ZIP-273 format 0)",
    TYPE_VK_BIRTHDAY: "Viewing Key Birthday Height",
    TYPE_SEED_FINGERPRINT: "Seed Fingerprint",
    TYPE_KEY_DERIVATION_PATHS: "Key Derivation Paths",
    TYPE_EXPIRY_HEIGHT: "Address Expiry Height",
    TYPE_EXPIRY_TIME: "Address Expiry Time",
    TYPE_PQ_INDEX_MAPPING: "PQ Index Mapping",
}

# hrp -> (kind, revision, network)
HRP_INFO: dict[str, tuple[str, int, str]] = {
    "u": ("ua", 0, "mainnet"),
    "utest": ("ua", 0, "testnet"),
    "uregtest": ("ua", 0, "regtest"),
    "zu": ("ua_zu", 2, "mainnet"),
    "zutest": ("ua_zu", 2, "testnet"),
    "zuregtest": ("ua_zu", 2, "regtest"),
    "tu": ("ua_tu", 2, "mainnet"),
    "tutest": ("ua_tu", 2, "testnet"),
    "turegtest": ("ua_tu", 2, "regtest"),
    "uview": ("ufvk", 0, "mainnet"),
    "uviewtest": ("ufvk", 0, "testnet"),
    "uviewregtest": ("ufvk", 0, "regtest"),
    "uvf": ("ufvk", 2, "mainnet"),
    "uvftest": ("ufvk", 2, "testnet"),
    "uvfregtest": ("ufvk", 2, "regtest"),
    "uivk": ("uivk", 0, "mainnet"),
    "uivktest": ("uivk", 0, "testnet"),
    "uivkregtest": ("uivk", 0, "regtest"),
    "uvi": ("uivk", 2, "mainnet"),
    "uvitest": ("uivk", 2, "testnet"),
    "uviregtest": ("uivk", 2, "regtest"),
}


class UnifiedError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Issue:
    severity: str  # "error" | "warning" | "info"
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "code": self.code, "message": self.message}


@dataclass
class UnifiedItem:
    typecode: int
    value: bytes
    name: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "typecode": self.typecode,
            "typecode_hex": f"0x{self.typecode:02x}",
            "name": self.name,
            "length": len(self.value),
            "value_hex": self.value.hex(),
            "metadata": self.metadata,
        }


@dataclass
class DecodedUnified:
    raw: str
    hrp: str
    kind: str  # "ua" | "ua_zu" | "ua_tu" | "ufvk" | "uivk"
    revision: int  # 0 or 2
    network: str  # "mainnet" | "testnet" | "regtest"
    items: list[UnifiedItem] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    canonical_roundtrip: Optional[str] = None
    padding_ok: bool = True

    @property
    def valid(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "valid": self.valid,
            "hrp": self.hrp,
            "kind": self.kind,
            "revision": self.revision,
            "network": self.network,
            "padding_ok": self.padding_ok,
            "roundtrip_matches": self.canonical_roundtrip == self.raw.lower()
            if self.canonical_roundtrip is not None
            else False,
            "canonical_roundtrip": self.canonical_roundtrip,
            "items": [it.to_dict() for it in self.items],
            "issues": [i.to_dict() for i in self.issues],
        }


def is_metadata(typecode: int) -> bool:
    return METADATA_MIN <= typecode <= METADATA_MAX


def is_must_understand(typecode: int) -> bool:
    return MUST_UNDERSTAND_MIN <= typecode <= MUST_UNDERSTAND_MAX


def is_experimental(typecode: int) -> bool:
    return EXPERIMENTAL_MIN <= typecode <= EXPERIMENTAL_MAX


def typecode_label(typecode: int) -> str:
    if typecode in TYPE_NAMES:
        return TYPE_NAMES[typecode]
    if is_experimental(typecode):
        return f"Experimental (0x{typecode:04x})"
    if is_must_understand(typecode):
        return f"Unknown MUST-understand Metadata (0x{typecode:02x})"
    if is_metadata(typecode):
        return f"Unknown Non-MUST-understand Metadata (0x{typecode:02x})"
    return f"Unassigned/Unknown (0x{typecode:02x})"


def padding_bytes(hrp: str) -> bytes:
    encoded = hrp.encode("ascii")
    if len(encoded) > 16:
        raise UnifiedError("HRP_TOO_LONG", f"HRP {hrp!r} exceeds 16 bytes")
    return encoded + b"\x00" * (16 - len(encoded))


def _parse_p2sh_vk_item(value: bytes, kind: str) -> dict[str, Any]:
    template_len, off = parse_compact_size(value, 0)
    if off + template_len > len(value):
        raise UnifiedError("P2SH_VK_TRUNCATED", "Truncated BIP-388 descriptor template")
    template_raw = value[off : off + template_len]
    off += template_len
    try:
        template = template_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise UnifiedError("P2SH_VK_TEMPLATE_ASCII", "BIP-388 descriptor template must be US-ASCII") from exc
    if kind == "uivk" and "/**" in template:
        raise UnifiedError(
            "P2SH_IVK_WILDCARD",
            "P2SH UIVK BIP-388 template must use /* rather than /**",
        )
    key_count, off = parse_compact_size(value, off)
    expected_rest = key_count * 65
    if off + expected_rest != len(value):
        raise UnifiedError(
            "P2SH_VK_KEY_LENGTH",
            f"P2SH viewing key expects {expected_rest} bytes for {key_count} keys, got {len(value) - off}",
        )
    keys: list[tuple[bytes, bytes]] = []
    for _ in range(key_count):
        cc = value[off : off + 32]
        pk = value[off + 32 : off + 65]
        off += 65
        if pk[0] not in (0x02, 0x03):
            raise UnifiedError("P2SH_VK_BAD_PUBKEY", "P2SH viewing key contains non-compressed secp256k1 pubkey")
        keys.append((cc, pk))
    if keys != sorted(keys):
        raise UnifiedError("P2SH_VK_KEYS_UNSORTED", "P2SH viewing key entries are not sorted lexicographically")
    return {"template": template, "key_count": key_count}


def _parse_pq_mapping(value: bytes, pq_count: Optional[int]) -> list[tuple[int, int]]:
    if len(value) % 8 != 0:
        raise UnifiedError("PQ_MAPPING_LENGTH", "0xE2 PQ index mapping length must be a multiple of 8 bytes")
    pairs: list[tuple[int, int]] = []
    prev_j = -1
    seen_i: set[int] = set()
    for off in range(0, len(value), 8):
        j, i = struct.unpack_from("<II", value, off)
        if j <= prev_j:
            raise UnifiedError("PQ_MAPPING_ORDER", f"0xE2 diversifier index {j} is not strictly increasing")
        if i in seen_i:
            raise UnifiedError("PQ_MAPPING_NONINJECTIVE", f"0xE2 duplicate array index {i}")
        if pq_count is not None and i >= pq_count:
            raise UnifiedError("PQ_MAPPING_OOB", f"0xE2 array index {i} out of bounds for {pq_count} PQ entries")
        prev_j = j
        seen_i.add(i)
        pairs.append((j, i))
    return pairs


def encode_unified(items: list[tuple[int, bytes]], hrp: str) -> str:
    """Encode ZIP-316 (R0 or R2) unified items into canonical lowercase Bech32m."""
    hrp_lower = hrp.lower()
    if hrp_lower not in HRP_INFO:
        raise UnifiedError("UNKNOWN_HRP", f"Unsupported ZIP-316 HRP: {hrp!r}")
    kind, revision, _network = HRP_INFO[hrp_lower]

    non_empty = [(tc, bytes(val)) for tc, val in items if val is not None and len(val) > 0]
    if not any(not is_metadata(tc) for tc, _ in non_empty):
        raise UnifiedError("NO_NON_METADATA_ITEM", "UA/UVK must contain at least one non-metadata item")

    sorted_items = sorted(non_empty, key=lambda pair: pair[0])
    seen: set[int] = set()
    buf = bytearray()
    for tc, val in sorted_items:
        if tc in seen:
            raise UnifiedError("DUPLICATE_TYPECODE", f"Duplicate typecode 0x{tc:02x}")
        seen.add(tc)
        if revision == 0 and is_must_understand(tc):
            raise UnifiedError(
                "R0_MUST_UNDERSTAND_FORBIDDEN",
                f"Revision 0 HRP {hrp_lower!r} forbids MUST-understand metadata 0x{tc:02x}",
            )
        if kind == "ua_zu" and tc in (TYPE_P2PKH, TYPE_P2SH, TYPE_PQ_TRANSPARENT_F0):
            raise UnifiedError(
                "ZU_TRANSPARENT_FORBIDDEN",
                f"Shielded-only R2 'zu' address forbids typecode 0x{tc:02x}",
            )
        buf.extend(write_compact_size(tc))
        buf.extend(write_compact_size(len(val)))
        buf.extend(val)

    if TYPE_P2PKH in seen and TYPE_P2SH in seen:
        raise UnifiedError("P2PKH_AND_P2SH", "UA/UVK cannot contain both P2PKH (0x00) and P2SH (0x01)")

    buf.extend(padding_bytes(hrp_lower))
    if len(buf) < MIN_L_M or len(buf) > MAX_L_M:
        raise UnifiedError("PAYLOAD_LENGTH", f"Padded payload length {len(buf)} outside [{MIN_L_M}, {MAX_L_M}]")

    jumbled = f4jumble(bytes(buf))
    words = list(convertbits(jumbled, 8, 5, True))
    return bech32_encode(hrp_lower, words, Encoding.BECH32M)


def lint_unified(
    encoded: str,
    *,
    expected_network: Optional[str] = None,
    current_height: Optional[int] = None,
    current_time: Optional[int] = None,
    allow_experimental: bool = True,
) -> DecodedUnified:
    """Decode and deeply lint a ZIP-316 R0/R2 Unified Address, UFVK, or UIVK."""
    raw = encoded.strip()
    issues: list[Issue] = []

    try:
        hrp, words, spec = bech32_decode(raw)
    except Bech32Error as exc:
        return DecodedUnified(
            raw=raw,
            hrp="",
            kind="unknown",
            revision=-1,
            network="unknown",
            issues=[Issue("error", exc.code, str(exc))],
            padding_ok=False,
        )

    if spec != Encoding.BECH32M:
        issues.append(Issue("error", "NOT_BECH32M", "ZIP-316 requires Bech32m encoding, found legacy Bech32"))

    if hrp not in HRP_INFO:
        issues.append(Issue("error", "UNKNOWN_HRP", f"Unrecognized ZIP-316 HRP {hrp!r}"))
        return DecodedUnified(
            raw=raw,
            hrp=hrp,
            kind="unknown",
            revision=-1,
            network="unknown",
            issues=issues,
            padding_ok=False,
        )

    kind, revision, network = HRP_INFO[hrp]
    if raw.upper() == raw:
        issues.append(Issue("info", "UPPERCASE_PRESENTATION", "Uppercase form is valid for QR presentation; canonical form is lowercase"))

    if expected_network and network != expected_network:
        issues.append(
            Issue(
                "error",
                "NETWORK_MISMATCH",
                f"Expected {expected_network} HRP, got {network} ({hrp!r})",
            )
        )

    try:
        jumbled = convertbits(words, 5, 8, False)
    except Bech32Error as exc:
        issues.append(Issue("error", exc.code, str(exc)))
        return DecodedUnified(
            raw=raw,
            hrp=hrp,
            kind=kind,
            revision=revision,
            network=network,
            issues=issues,
            padding_ok=False,
        )

    if len(jumbled) < MIN_L_M or len(jumbled) > MAX_L_M:
        issues.append(
            Issue(
                "error",
                "F4JUMBLE_LENGTH",
                f"Decoded byte length {len(jumbled)} outside ZIP-316 F4Jumble range [{MIN_L_M}, {MAX_L_M}]",
            )
        )
        return DecodedUnified(
            raw=raw,
            hrp=hrp,
            kind=kind,
            revision=revision,
            network=network,
            issues=issues,
            padding_ok=False,
        )

    try:
        unpacked = f4jumble_inv(jumbled)
    except F4JumbleError as exc:
        issues.append(Issue("error", exc.code, str(exc)))
        return DecodedUnified(
            raw=raw,
            hrp=hrp,
            kind=kind,
            revision=revision,
            network=network,
            issues=issues,
            padding_ok=False,
        )

    expected_pad = padding_bytes(hrp)
    actual_pad = unpacked[-16:]
    padding_ok = actual_pad == expected_pad
    if not padding_ok:
        issues.append(
            Issue(
                "error",
                "INVALID_PADDING",
                f"Trailing 16-byte HRP padding mismatch (expected {expected_pad.hex()}, got {actual_pad.hex()})",
            )
        )

    tlv_bytes = unpacked[:-16]
    off = 0
    prev_tc = -1
    seen_tcs: set[int] = set()
    items: list[UnifiedItem] = []

    while off < len(tlv_bytes):
        try:
            tc, off = parse_compact_size(tlv_bytes, off)
            length, off = parse_compact_size(tlv_bytes, off)
        except CompactSizeError as exc:
            issues.append(Issue("error", exc.code, str(exc)))
            break
        if off + length > len(tlv_bytes):
            issues.append(
                Issue(
                    "error",
                    "TLV_TRUNCATED",
                    f"Item 0x{tc:02x} claims {length} bytes, only {len(tlv_bytes) - off} remain",
                )
            )
            break
        val = tlv_bytes[off : off + length]
        off += length

        if tc in seen_tcs:
            issues.append(Issue("error", "DUPLICATE_TYPECODE", f"Duplicate typecode 0x{tc:02x}"))
        elif tc <= prev_tc:
            issues.append(
                Issue(
                    "error",
                    "NON_CANONICAL_ORDER",
                    f"Typecode 0x{tc:02x} appears after 0x{prev_tc:02x}; ZIP-316 requires strict ascending order",
                )
            )
        seen_tcs.add(tc)
        prev_tc = tc
        items.append(UnifiedItem(typecode=tc, value=val, name=typecode_label(tc)))

    # Rule checks
    is_ua = kind.startswith("ua")
    is_vk = kind in ("ufvk", "uivk")

    if not any(not is_metadata(it.typecode) for it in items):
        issues.append(Issue("error", "NO_NON_METADATA_ITEM", "ZIP-316 requires at least one non-metadata item"))

    if TYPE_P2PKH in seen_tcs and TYPE_P2SH in seen_tcs:
        issues.append(Issue("error", "P2PKH_AND_P2SH", "Cannot contain both P2PKH (0x00) and P2SH (0x01)"))

    has_shielded = (TYPE_SAPLING in seen_tcs) or (TYPE_ORCHARD in seen_tcs)
    if is_ua and not has_shielded:
        # ZIP-316 allows PQ-only (e.g. ZIP-48) in tu, otherwise requires shielded
        if not (kind == "ua_tu" and TYPE_PQ_TRANSPARENT_F0 in seen_tcs):
            issues.append(
                Issue("error", "MISSING_SHIELDED_RECEIVER", "Unified Address must contain at least one shielded receiver (Sapling or Orchard)")
            )
    if revision == 0 and is_vk and not has_shielded:
        issues.append(
            Issue("error", "R0_VK_MISSING_SHIELDED", "Revision 0 UFVK/UIVK must contain at least one shielded viewing key item")
        )

    if kind == "ua_zu":
        for bad in (TYPE_P2PKH, TYPE_P2SH, TYPE_PQ_TRANSPARENT_F0):
            if bad in seen_tcs:
                issues.append(
                    Issue("error", "ZU_FORBIDS_TRANSPARENT", f"Shielded-only R2 'zu' address must not contain {typecode_label(bad)} (0x{bad:02x})")
                )

    if revision == 0 and TYPE_PQ_TRANSPARENT_F0 in seen_tcs:
        issues.append(Issue("error", "R0_FORBIDS_PQ", "Typecode 0x04 (PQ transparent) requires Revision 2 HRP"))

    if is_ua and TYPE_PQ_TRANSPARENT_F0 in seen_tcs:
        for incompat in (TYPE_P2PKH, TYPE_P2SH, TYPE_SAPLING):
            if incompat in seen_tcs:
                issues.append(
                    Issue(
                        "error",
                        "PQ_PAIRING_FORBIDDEN",
                        f"ZIP-273/ZIP-316 forbids pairing PQ receiver (0x04) with {typecode_label(incompat)} (0x{incompat:02x})",
                    )
                )

    # Item-level length & semantics
    now_ts = int(time.time()) if current_time is None else current_time
    birthday_height: Optional[int] = None
    expiry_height: Optional[int] = None
    pq_count: Optional[int] = None

    # Pre-scan PQ entry count for 0xE2 validation
    for it in items:
        if it.typecode == TYPE_PQ_TRANSPARENT_F0 and is_vk:
            if len(it.value) == 0 or len(it.value) % 33 != 0:
                issues.append(
                    Issue("error", "PQ_VK_LENGTH", f"PQ viewing key length {len(it.value)} must be a positive multiple of 33")
                )
            else:
                pq_count = len(it.value) // 33

    for it in items:
        tc, val = it.typecode, it.value
        if is_must_understand(tc) and revision == 0:
            issues.append(
                Issue("error", "R0_MUST_UNDERSTAND_FORBIDDEN", f"Revision 0 forbids MUST-understand metadata 0x{tc:02x}")
            )
        if is_experimental(tc):
            sev = "info" if allow_experimental else "warning"
            issues.append(
                Issue(sev, "EXPERIMENTAL_TYPECODE", f"Experimental typecode 0x{tc:04x} ({len(val)} bytes); wallets require explicit opt-in")
            )
            continue

        if is_ua:
            expected_ua_lens = {
                TYPE_P2PKH: 20,
                TYPE_P2SH: 20,
                TYPE_SAPLING: 43,
                TYPE_ORCHARD: 43,
                TYPE_PQ_TRANSPARENT_F0: 33,
            }
            if tc in expected_ua_lens and len(val) != expected_ua_lens[tc]:
                issues.append(
                    Issue(
                        "error",
                        "INVALID_ITEM_LENGTH",
                        f"{typecode_label(tc)} receiver must be {expected_ua_lens[tc]} bytes, got {len(val)}",
                    )
                )
            if tc == TYPE_PQ_TRANSPARENT_F0 and len(val) == 33:
                it.metadata["pq_scheme"] = val[0]
                it.metadata["pq_commitment_hex"] = val[1:].hex()

        elif kind == "ufvk":
            if tc == TYPE_P2PKH and len(val) != 65:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"P2PKH UFVK item must be 65 bytes, got {len(val)}"))
            elif tc == TYPE_P2SH:
                if revision == 0:
                    issues.append(Issue("error", "R0_FORBIDS_P2SH_VK", "P2SH viewing key item (0x01) is only permitted in Revision 2"))
                else:
                    try:
                        it.metadata.update(_parse_p2sh_vk_item(val, "ufvk"))
                    except UnifiedError as exc:
                        issues.append(Issue("error", exc.code, str(exc)))
            elif tc == TYPE_SAPLING and len(val) != 128:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Sapling UFVK item must be 128 bytes, got {len(val)}"))
            elif tc == TYPE_ORCHARD and len(val) != 96:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Orchard UFVK item must be 96 bytes, got {len(val)}"))
            elif tc == TYPE_PQ_TRANSPARENT_F0 and pq_count is not None:
                it.metadata["pq_entry_count"] = pq_count

        elif kind == "uivk":
            if tc == TYPE_P2PKH and len(val) != 65:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"P2PKH UIVK item must be 65 bytes, got {len(val)}"))
            elif tc == TYPE_P2SH:
                if revision == 0:
                    issues.append(Issue("error", "R0_FORBIDS_P2SH_VK", "P2SH viewing key item (0x01) is only permitted in Revision 2"))
                else:
                    try:
                        it.metadata.update(_parse_p2sh_vk_item(val, "uivk"))
                    except UnifiedError as exc:
                        issues.append(Issue("error", exc.code, str(exc)))
            elif tc == TYPE_SAPLING and len(val) != 64:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Sapling UIVK item must be 64 bytes, got {len(val)}"))
            elif tc == TYPE_ORCHARD and len(val) != 64:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Orchard UIVK item must be 64 bytes, got {len(val)}"))
            elif tc == TYPE_PQ_TRANSPARENT_F0 and pq_count is not None:
                it.metadata["pq_entry_count"] = pq_count

        # Metadata validations
        if tc == TYPE_VK_BIRTHDAY:
            if not is_vk:
                issues.append(Issue("error", "BIRTHDAY_IN_UA", "Metadata 0xC0 (Birthday Height) is only permitted in UFVK/UIVK"))
            elif len(val) != 4:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Metadata 0xC0 must be 4 bytes (u32 LE), got {len(val)}"))
            else:
                birthday_height = struct.unpack("<I", val)[0]
                it.metadata["birthday_height"] = birthday_height
        elif tc == TYPE_SEED_FINGERPRINT:
            if kind != "ufvk":
                issues.append(Issue("error", "SEED_FP_SCOPE", "Metadata 0xC1 (Seed Fingerprint) is only permitted in UFVK"))
            elif len(val) != 32:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Metadata 0xC1 must be 32 bytes, got {len(val)}"))
        elif tc == TYPE_KEY_DERIVATION_PATHS:
            if kind != "ufvk":
                issues.append(Issue("error", "KDP_SCOPE", "Metadata 0xC2 (Key Derivation Paths) is only permitted in UFVK"))
            else:
                try:
                    n_entries, _ = parse_compact_size(val, 0)
                    if n_entries < 1:
                        issues.append(Issue("error", "KDP_EMPTY", "Metadata 0xC2 must contain at least 1 entry"))
                    it.metadata["entry_count"] = n_entries
                except CompactSizeError as exc:
                    issues.append(Issue("error", exc.code, str(exc)))
        elif tc == TYPE_EXPIRY_HEIGHT:
            if len(val) != 4:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Metadata 0xE0 (Expiry Height) must be 4 bytes (u32 LE), got {len(val)}"))
            else:
                expiry_height = struct.unpack("<I", val)[0]
                it.metadata["expiry_height"] = expiry_height
                if current_height is not None and current_height > expiry_height:
                    issues.append(
                        Issue(
                            "warning",
                            "ADDRESS_EXPIRED_HEIGHT",
                            f"Expired: current height {current_height} exceeds expiry height {expiry_height}",
                        )
                    )
        elif tc == TYPE_EXPIRY_TIME:
            if len(val) != 8:
                issues.append(Issue("error", "INVALID_ITEM_LENGTH", f"Metadata 0xE1 (Expiry Time) must be 8 bytes (u64 LE), got {len(val)}"))
            else:
                expiry_time = struct.unpack("<Q", val)[0]
                it.metadata["expiry_time"] = expiry_time
                if now_ts > expiry_time:
                    issues.append(
                        Issue(
                            "warning",
                            "ADDRESS_EXPIRED_TIME",
                            f"Expired: current Unix time {now_ts} exceeds expiry time {expiry_time}",
                        )
                    )
        elif tc == TYPE_PQ_INDEX_MAPPING:
            if not is_vk or revision < 2 or TYPE_PQ_TRANSPARENT_F0 not in seen_tcs:
                issues.append(
                    Issue("error", "PQ_MAPPING_SCOPE", "Metadata 0xE2 requires a Revision 2 UFVK/UIVK containing a 0x04 PQ item")
                )
            else:
                try:
                    pairs = _parse_pq_mapping(val, pq_count)
                    it.metadata["mappings"] = [{"diversifier_index": j, "array_index": i} for j, i in pairs]
                except UnifiedError as exc:
                    issues.append(Issue("error", exc.code, str(exc)))
        elif is_must_understand(tc):
            issues.append(
                Issue("warning", "UNKNOWN_MUST_UNDERSTAND", f"Unknown MUST-understand metadata typecode 0x{tc:02x}; compliant R2 consumers must reject if unsupported")
            )
        elif tc not in (TYPE_P2PKH, TYPE_P2SH, TYPE_SAPLING, TYPE_ORCHARD, TYPE_PQ_TRANSPARENT_F0):
            if not is_metadata(tc):
                issues.append(
                    Issue("info", "UNASSIGNED_TYPECODE", f"Unrecognized/future typecode 0x{tc:02x} ({len(val)} bytes); forward-compatible consumer ignores it")
                )

    if birthday_height is not None and expiry_height is not None and birthday_height > expiry_height:
        issues.append(
            Issue(
                "error",
                "BIRTHDAY_AFTER_EXPIRY",
                f"Viewing key birthday height ({birthday_height}) exceeds address expiry height ({expiry_height})",
            )
        )

    # Privacy & upgrade-readiness diagnostics
    if is_ua and (TYPE_P2PKH in seen_tcs or TYPE_P2SH in seen_tcs):
        issues.append(
            Issue(
                "warning",
                "TRANSPARENT_FALLBACK_RISK",
                "Contains a transparent receiver; senders without shielded support may pay transparently and leak linkability on-chain",
            )
        )
    if is_ua and TYPE_SAPLING in seen_tcs and TYPE_ORCHARD not in seen_tcs:
        issues.append(
            Issue(
                "warning",
                "NO_ORCHARD_RECEIVER",
                "Contains Sapling without Orchard; add an Orchard receiver (or migrate to R2 'zu') for modern pool readiness",
            )
        )
    if is_ua and (TYPE_EXPIRY_HEIGHT in seen_tcs or TYPE_EXPIRY_TIME in seen_tcs):
        issues.append(
            Issue(
                "info",
                "EXPIRY_LINKABILITY_NOTE",
                "ZIP-316 R2 expiry metadata can link diversified addresses if reused verbatim across distinct invoices",
            )
        )

    # Canonical round-trip re-encode
    roundtrip: Optional[str] = None
    if padding_ok and not any(i.code in ("DUPLICATE_TYPECODE", "NON_CANONICAL_ORDER", "TLV_TRUNCATED", "COMPACTSIZE_NONCANONICAL", "COMPACTSIZE_TRUNCATED", "NO_NON_METADATA_ITEM", "P2PKH_AND_P2SH", "R0_MUST_UNDERSTAND_FORBIDDEN", "ZU_FORBIDS_TRANSPARENT") for i in issues):
        try:
            roundtrip = encode_unified([(it.typecode, it.value) for it in items], hrp)
            if roundtrip != raw.lower():
                issues.append(
                    Issue("error", "ROUNDTRIP_MISMATCH", "Re-encoding decoded items does not reproduce the original Bech32m string")
                )
        except UnifiedError as exc:
            issues.append(Issue("error", exc.code, f"Round-trip failed: {exc}"))

    return DecodedUnified(
        raw=raw,
        hrp=hrp,
        kind=kind,
        revision=revision,
        network=network,
        items=items,
        issues=issues,
        canonical_roundtrip=roundtrip,
        padding_ok=padding_ok,
    )


def decode_unified(encoded: str, expected_hrp: Optional[str] = None) -> DecodedUnified:
    res = lint_unified(encoded)
    if expected_hrp is not None and res.hrp != expected_hrp.lower():
        res.issues.append(
            Issue("error", "HRP_MISMATCH", f"Expected HRP {expected_hrp!r}, got {res.hrp!r}")
        )
    if not res.valid:
        first_err = next(i for i in res.issues if i.severity == "error")
        raise UnifiedError(first_err.code, first_err.message)
    return res
