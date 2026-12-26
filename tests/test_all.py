"""Automated conformance tests against official zcash/zcash-test-vectors + adversarial cases."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from zcash_ua_doctor.bech32m import Bech32Error, Encoding, bech32_decode, bech32_encode, convertbits
from zcash_ua_doctor.compactsize import CompactSizeError, parse_compact_size, write_compact_size
from zcash_ua_doctor.f4jumble import F4JumbleError, f4jumble, f4jumble_inv
from zcash_ua_doctor.grpc_probe import decode_block_id_proto, decode_lightd_info_proto
from zcash_ua_doctor.zip316 import (
    TYPE_EXPIRY_HEIGHT,
    TYPE_EXPIRY_TIME,
    TYPE_ORCHARD,
    TYPE_P2PKH,
    TYPE_P2SH,
    TYPE_PQ_INDEX_MAPPING,
    TYPE_PQ_TRANSPARENT_F0,
    TYPE_SAPLING,
    TYPE_VK_BIRTHDAY,
    UnifiedError,
    encode_unified,
    lint_unified,
)
from zcash_ua_doctor.zip320 import TexError, decode_tex, encode_tex, lint_tex, t1_to_tex, tex_to_t1
from zcash_ua_doctor.zip321 import lint_uri

VECTORS = ROOT / "tests" / "vectors"


def _load_tv(name: str) -> list:
    data = json.loads((VECTORS / name).read_text(encoding="utf-8"))
    # Rows 0 and 1 are provenance comment and column headers
    return data[2:]


def test_official_f4jumble_vectors() -> None:
    rows = _load_tv("f4jumble.json")
    assert len(rows) == 8
    for normal_hex, jumbled_hex in rows:
        normal = bytes.fromhex(normal_hex)
        jumbled = bytes.fromhex(jumbled_hex)
        assert f4jumble(normal) == jumbled
        assert f4jumble_inv(jumbled) == normal


def test_f4jumble_rejects_short_input() -> None:
    with pytest.raises(F4JumbleError):
        f4jumble(b"\x00" * 47)
    with pytest.raises(F4JumbleError):
        f4jumble_inv(b"\x00" * 47)


def test_official_zip316_r0_unified_addresses() -> None:
    rows = _load_tv("unified_address.json")
    assert len(rows) == 60
    for row in rows:
        p2pkh, p2sh, sap, orch, unk_tc, unk_hex, ua_str = row[:7]
        res = lint_unified(ua_str, expected_network="mainnet")
        assert res.valid, f"R0 UA failed: {res.issues}"
        assert res.revision == 0
        assert res.hrp == "u"
        assert res.canonical_roundtrip == ua_str
        by_tc = {it.typecode: it.value.hex() for it in res.items}
        if p2pkh is not None:
            assert by_tc[TYPE_P2PKH] == p2pkh
        if p2sh is not None:
            assert by_tc[TYPE_P2SH] == p2sh
        if sap is not None:
            assert by_tc[TYPE_SAPLING] == sap
        if orch is not None:
            assert by_tc[TYPE_ORCHARD] == orch
        if unk_tc is not None and unk_hex is not None:
            assert by_tc[unk_tc] == unk_hex
        # Also verify uppercase QR form decodes identically
        res_upper = lint_unified(ua_str.upper(), expected_network="mainnet")
        assert res_upper.valid
        assert res_upper.canonical_roundtrip == ua_str


def test_official_zip316_r2_unified_addresses() -> None:
    rows = _load_tv("unified_address_r2.json")
    assert len(rows) == 60
    for row in rows:
        p2pkh, p2sh, sap, orch, exp_h, exp_t, ua_str = row[:7]
        res = lint_unified(ua_str, expected_network="mainnet", current_height=0, current_time=0)
        assert res.valid, f"R2 UA failed ({ua_str[:16]}): {res.issues}"
        assert res.revision == 2
        assert res.canonical_roundtrip == ua_str
        by_tc = {it.typecode: it for it in res.items}
        if p2pkh is not None:
            assert res.hrp == "tu"
            assert by_tc[TYPE_P2PKH].value.hex() == p2pkh
        elif p2sh is not None:
            assert res.hrp == "tu"
            assert by_tc[TYPE_P2SH].value.hex() == p2sh
        else:
            # ZIP-316 R2 allows shielded-only receivers under either 'zu' or 'tu'
            assert res.hrp in ("zu", "tu")
        if sap is not None:
            assert by_tc[TYPE_SAPLING].value.hex() == sap
        if orch is not None:
            assert by_tc[TYPE_ORCHARD].value.hex() == orch
        if exp_h is not None:
            assert by_tc[TYPE_EXPIRY_HEIGHT].metadata["expiry_height"] == exp_h
        if exp_t is not None:
            assert by_tc[TYPE_EXPIRY_TIME].metadata["expiry_time"] == exp_t


def test_official_zip316_r0_ufvk_vectors() -> None:
    rows = _load_tv("unified_full_viewing_keys.json")
    assert len(rows) == 20
    for row in rows:
        t_key, sap_fvk, orch_fvk, unk_tc, unk_hex, ufvk_str = row[:6]
        res = lint_unified(ufvk_str, expected_network="mainnet")
        assert res.valid, f"R0 UFVK failed: {res.issues}"
        assert res.kind == "ufvk" and res.revision == 0 and res.hrp == "uview"
        assert res.canonical_roundtrip == ufvk_str
        by_tc = {it.typecode: it.value.hex() for it in res.items}
        if t_key is not None:
            assert by_tc[TYPE_P2PKH] == t_key
        if sap_fvk is not None:
            assert by_tc[TYPE_SAPLING] == sap_fvk
        if orch_fvk is not None:
            assert by_tc[TYPE_ORCHARD] == orch_fvk
        if unk_tc is not None and unk_hex is not None:
            assert by_tc[unk_tc] == unk_hex


def test_official_zip316_r0_uivk_vectors() -> None:
    rows = _load_tv("unified_incoming_viewing_keys.json")
    assert len(rows) == 20
    for row in rows:
        t_key, sap_ivk, orch_ivk, unk_tc, unk_hex, uivk_str = row[:6]
        res = lint_unified(uivk_str, expected_network="mainnet")
        assert res.valid, f"R0 UIVK failed: {res.issues}"
        assert res.kind == "uivk" and res.revision == 0 and res.hrp == "uivk"
        assert res.canonical_roundtrip == uivk_str
        by_tc = {it.typecode: it.value.hex() for it in res.items}
        if t_key is not None:
            assert by_tc[TYPE_P2PKH] == t_key
        if sap_ivk is not None:
            assert by_tc[TYPE_SAPLING] == sap_ivk
        if orch_ivk is not None:
            assert by_tc[TYPE_ORCHARD] == orch_ivk
        if unk_tc is not None and unk_hex is not None:
            assert by_tc[unk_tc] == unk_hex


def test_official_zip316_r2_viewing_keys_and_derived_uas() -> None:
    rows = _load_tv("unified_viewing_keys_r2.json")
    assert len(rows) == 20
    for row in rows:
        ufvk_str = row[6]
        uivk_str = row[11]
        derived_ua = row[16]
        exp_h = row[4]
        exp_t = row[5]
        for s, expected_kind in ((ufvk_str, "ufvk"), (uivk_str, "uivk")):
            res = lint_unified(s, expected_network="mainnet", current_height=0, current_time=0)
            assert res.valid, f"R2 {expected_kind} failed: {res.issues}"
            assert res.kind == expected_kind and res.revision == 2
            assert res.canonical_roundtrip == s
            by_tc = {it.typecode: it for it in res.items}
            if exp_h is not None:
                assert by_tc[TYPE_EXPIRY_HEIGHT].metadata["expiry_height"] == exp_h
            if exp_t is not None:
                assert by_tc[TYPE_EXPIRY_TIME].metadata["expiry_time"] == exp_t
        ua_res = lint_unified(derived_ua, expected_network="mainnet", current_height=0, current_time=0)
        assert ua_res.valid, f"R2 derived UA failed: {ua_res.issues}"
        assert ua_res.revision == 2
        assert ua_res.canonical_roundtrip == derived_ua


def test_official_zip320_tex_vectors() -> None:
    rows = _load_tv("zip_0320.json")
    assert len(rows) == 15
    for t_addr, p2pkh_hex, tex_addr, _acct, _idx in rows:
        p2pkh = bytes.fromhex(p2pkh_hex)
        assert encode_tex(p2pkh, "mainnet") == tex_addr
        assert decode_tex(tex_addr, "tex") == p2pkh
        assert t1_to_tex(t_addr) == tex_addr
        assert tex_to_t1(tex_addr) == t_addr
        res = lint_tex(tex_addr, expected_network="mainnet")
        assert res.valid
        assert res.equivalent_t1 == t_addr


def _raw_encode_unvalidated(items: list[tuple[int, bytes]], hrp: str) -> str:
    payload = bytearray()
    for tc, val in items:
        payload.extend(write_compact_size(tc))
        payload.extend(write_compact_size(len(val)))
        payload.extend(val)
    payload.extend(hrp.encode("ascii") + b"\x00" * (16 - len(hrp)))
    jumbled = f4jumble(bytes(payload))
    return bech32_encode(hrp, list(convertbits(jumbled, 8, 5, True)), Encoding.BECH32M)


def test_zip316_r2_pq_valid_and_invalid_rules() -> None:
    orch = bytes(range(43))
    sap = bytes(range(10, 53))
    p2pkh = bytes(range(20))
    pq = b"\x00" + bytes(range(32))  # format 0: 1B scheme + 32B commitment

    # Valid: tu1 with Orchard + PQ (0x04)
    tu_pq = encode_unified([(TYPE_ORCHARD, orch), (TYPE_PQ_TRANSPARENT_F0, pq)], "tu")
    res = lint_unified(tu_pq)
    assert res.valid, res.issues
    assert res.hrp == "tu"
    assert any(it.typecode == TYPE_PQ_TRANSPARENT_F0 and it.metadata["pq_scheme"] == 0 for it in res.items)

    # Valid: tu1 with PQ only (ZIP-48 threshold address)
    tu_pq_only = encode_unified([(TYPE_PQ_TRANSPARENT_F0, pq)], "tu")
    assert lint_unified(tu_pq_only).valid

    # Invalid: PQ inside shielded-only zu1
    bad_zu = _raw_encode_unvalidated([(TYPE_ORCHARD, orch), (TYPE_PQ_TRANSPARENT_F0, pq)], "zu")
    codes = {i.code for i in lint_unified(bad_zu).issues}
    assert "ZU_FORBIDS_TRANSPARENT" in codes

    # Invalid: PQ paired with Sapling in tu1
    bad_pair_sap = _raw_encode_unvalidated([(TYPE_SAPLING, sap), (TYPE_PQ_TRANSPARENT_F0, pq)], "tu")
    assert "PQ_PAIRING_FORBIDDEN" in {i.code for i in lint_unified(bad_pair_sap).issues}

    # Invalid: PQ paired with P2PKH in tu1
    bad_pair_p2 = _raw_encode_unvalidated([(TYPE_P2PKH, p2pkh), (TYPE_PQ_TRANSPARENT_F0, pq)], "tu")
    assert "PQ_PAIRING_FORBIDDEN" in {i.code for i in lint_unified(bad_pair_p2).issues}

    # Invalid: PQ inside R0 u1
    bad_r0 = _raw_encode_unvalidated([(TYPE_ORCHARD, orch), (TYPE_PQ_TRANSPARENT_F0, pq)], "u")
    assert "R0_FORBIDS_PQ" in {i.code for i in lint_unified(bad_r0).issues}


def test_zip316_metadata_and_encoding_negatives() -> None:
    orch = bytes(range(43))
    sap = bytes(range(1, 44))
    p2pkh = bytes(range(20))
    p2sh = bytes(range(5, 25))

    # Non-canonical ordering
    unsorted = _raw_encode_unvalidated([(TYPE_ORCHARD, orch), (TYPE_SAPLING, sap)], "zu")
    assert "NON_CANONICAL_ORDER" in {i.code for i in lint_unified(unsorted).issues}

    # Duplicate typecode
    dup = _raw_encode_unvalidated([(TYPE_ORCHARD, orch), (TYPE_ORCHARD, orch)], "zu")
    assert "DUPLICATE_TYPECODE" in {i.code for i in lint_unified(dup).issues}

    # Both P2PKH and P2SH
    both_t = _raw_encode_unvalidated([(TYPE_P2PKH, p2pkh), (TYPE_P2SH, p2sh), (TYPE_ORCHARD, orch)], "tu")
    assert "P2PKH_AND_P2SH" in {i.code for i in lint_unified(both_t).issues}

    # R0 with MUST-understand metadata 0xE0
    r0_exp = _raw_encode_unvalidated([(TYPE_ORCHARD, orch), (TYPE_EXPIRY_HEIGHT, struct.pack("<I", 4000000))], "u")
    assert "R0_MUST_UNDERSTAND_FORBIDDEN" in {i.code for i in lint_unified(r0_exp).issues}

    # Expired 0xE0 warning
    zu_exp = encode_unified([(TYPE_ORCHARD, orch), (TYPE_EXPIRY_HEIGHT, struct.pack("<I", 3000000))], "zu")
    res_exp = lint_unified(zu_exp, current_height=3716818)
    assert res_exp.valid
    assert "ADDRESS_EXPIRED_HEIGHT" in {i.code for i in res_exp.issues}

    # UVK birthday (0xC0) > expiry height (0xE0)
    bad_bday = encode_unified(
        [
            (TYPE_ORCHARD, bytes(range(96))),
            (TYPE_VK_BIRTHDAY, struct.pack("<I", 4000000)),
            (TYPE_EXPIRY_HEIGHT, struct.pack("<I", 3000000)),
        ],
        "uvf",
    )
    assert "BIRTHDAY_AFTER_EXPIRY" in {i.code for i in lint_unified(bad_bday).issues}

    # Valid & invalid 0xE2 PQ index mapping in R2 UVF
    pq_2 = b"\x00" + b"\x01" * 32 + b"\x00" + b"\x02" * 32
    good_map = struct.pack("<II", 0, 1) + struct.pack("<II", 5, 0)
    uvf_pq = encode_unified([(TYPE_PQ_TRANSPARENT_F0, pq_2), (TYPE_PQ_INDEX_MAPPING, good_map)], "uvf")
    assert lint_unified(uvf_pq).valid
    bad_map_oob = struct.pack("<II", 0, 2)  # out of bounds (only 2 entries: 0,1)
    uvf_pq_bad = encode_unified([(TYPE_PQ_TRANSPARENT_F0, pq_2), (TYPE_PQ_INDEX_MAPPING, bad_map_oob)], "uvf")
    assert "PQ_MAPPING_OOB" in {i.code for i in lint_unified(uvf_pq_bad).issues}

    # Mixed case rejected
    ua = encode_unified([(TYPE_ORCHARD, orch)], "zu")
    mixed = ua[:10].upper() + ua[10:]
    assert "MIXED_CASE" in {i.code for i in lint_unified(mixed).issues}

    # Wrong network check
    assert "NETWORK_MISMATCH" in {i.code for i in lint_unified(ua, expected_network="testnet").issues}

    # Non-canonical CompactSize rejected
    with pytest.raises(CompactSizeError):
        parse_compact_size(b"\xfd\x05\x00")


def test_zip321_payment_uri_valid_and_adversarial() -> None:
    ua_r2 = _load_tv("unified_address_r2.json")[0][6]
    ua_r0 = _load_tv("unified_address.json")[0][6]
    tex = _load_tv("zip_0320.json")[0][2]
    memo = base64.urlsafe_b64encode(b"Invoice #42").rstrip(b"=").decode("ascii")

    # Valid single-payment URI with memo, label, message
    uri = f"zcash:{ua_r2}?amount=1.25&memo={memo}&label=Shop&message=Thanks%20for%20shielding"
    parsed = lint_uri(uri)
    assert parsed.valid, parsed.issues
    assert len(parsed.payments) == 1
    assert parsed.payments[0].amount == "1.25"
    assert parsed.payments[0].memo_text == "Invoice #42"
    assert parsed.canonical_uri == uri

    # Valid multi-payment URI (non-sequential indices allowed)
    multi = f"zcash:?address={ua_r2}&amount=0.5&address.2={ua_r0}&amount.2=1.00000001"
    pm = lint_uri(multi)
    assert pm.valid, pm.issues
    assert len(pm.payments) == 2

    # Reject unknown req-* parameter
    assert "UNKNOWN_REQUIRED_PARAM" in {i.code for i in lint_uri(f"zcash:{ua_r2}?req-future=1").issues}

    # Reject padded base64url memo
    padded_memo = base64.urlsafe_b64encode(b"hi").decode("ascii")
    assert "INVALID_BASE64URL" in {i.code for i in lint_uri(f"zcash:{ua_r2}?memo={padded_memo}").issues}

    # Reject memo on TEX address
    assert "MEMO_ON_TRANSPARENT" in {i.code for i in lint_uri(f"zcash:{tex}?amount=0.1&memo={memo}").issues}

    # Reject >8 decimal places
    assert "INVALID_AMOUNT_SYNTAX" in {i.code for i in lint_uri(f"zcash:{ua_r2}?amount=0.123456789").issues}

    # Reject leading zero paramindex
    assert "INVALID_PARAM_INDEX" in {i.code for i in lint_uri(f"zcash:?address.01={ua_r2}&amount.01=1").issues}

    # Reject memo >512 bytes
    big_memo = base64.urlsafe_b64encode(b"A" * 513).rstrip(b"=").decode("ascii")
    assert "MEMO_TOO_LONG" in {i.code for i in lint_uri(f"zcash:{ua_r2}?memo={big_memo}").issues}

    # Reject >21M ZEC
    assert "AMOUNT_OVER_SUPPLY" in {i.code for i in lint_uri(f"zcash:{ua_r2}?amount=21000001").issues}


def test_bech32_vs_bech32m_rejection() -> None:
    # Encoding a TEX payload with legacy Bech32 must fail ZIP-320 lint
    legacy = bech32_encode("tex", list(convertbits(bytes(20), 8, 5, True)), Encoding.BECH32)
    assert "NOT_BECH32M" in {i.code for i in lint_tex(legacy).issues}
    with pytest.raises(Bech32Error):
        bech32_decode(legacy[:-1] + ("q" if legacy[-1] != "q" else "p"))


def test_grpc_protobuf_decoders() -> None:
    # LightdInfo sample wire bytes: version="v0.7.0", branch="42e13092", blockHeight=3716818, pqT=1, pqC=1
    def str_field(fn: int, s: str) -> bytes:
        b = s.encode("utf-8")
        return bytes([(fn << 3) | 2, len(b)]) + b

    def varint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)

    pb = (
        str_field(1, "v0.7.0")
        + str_field(6, "42e13092")
        + varint((7 << 3) | 0)
        + varint(3716818)
        + varint((19 << 3) | 0)
        + varint(1)
        + varint((20 << 3) | 0)
        + varint(1)
    )
    info = decode_lightd_info_proto(pb)
    assert info["version"] == "v0.7.0"
    assert info["consensus_branch_id"] == "42e13092"
    assert info["block_height"] == 3716818
    assert info["pq_transparent_support"] is True
    assert info["pq_compact_support"] is True

    # BlockID sample (LE hash reversed to display BE)
    h_be = bytes.fromhex("0000000000a91b5c9e6a546181ac86fd028fb4f8f67edc5a79e3108dcd720026")
    bid_pb = bytes([(1 << 3) | 0]) + varint(3716815) + bytes([(2 << 3) | 2, 32]) + h_be[::-1]
    bid = decode_block_id_proto(bid_pb)
    assert bid["height"] == 3716815
    assert bid["hash"] == h_be.hex()
