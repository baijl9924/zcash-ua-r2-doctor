# zcash-ua-r2-doctor

Zero-dependency Python library, CLI, offline browser inspector, and hourly public gRPC parity monitor for Zcash ZIP-316 (Revision 0 and Revision 2), ZIP-320 TEX addresses, ZIP-321 payment URIs, and NU8 light-wallet server readiness.

Live dashboard: https://baijl9924.github.io/zcash-ua-r2-doctor/

## Why this exists

Mainnet runs NU8 (`0x42e13092`, 25-second target block spacing after NU7) across heterogeneous backends (`Zebra:8.0.x`, `Zakura:1.10.x/1.11.x`, `ECC LightWalletD`, `Ztreamer`, and `zidecar`). Meanwhile, ZIP-316 Revision 2 introduces `zu`/`tu` Unified Addresses, `uvf`/`uvi` viewing keys, MUST-understand metadata (`0xE0` expiry height, `0xE1` expiry time, `0xE2` PQ index mapping), and ZIP-273 PQ transparent receivers (`0x04`).

`zcash-ua-r2-doctor` provides:
- Pure-stdlib Python codecs for Bech32m (BIP-350 without the 90-char cap), Base58Check, canonical CompactSize, and ZIP-316 F4Jumble/F4Jumble^-1.
- Deep linter for ZIP-316 R0 and R2 UAs/UFVKs/UIVKs, including typecode order, trailing 16-byte HRP padding, P2PKH/P2SH mutual exclusion, `zu` transparent prohibition, ZIP-273 `0x04` pairing rules (Orchard only, never P2PKH/P2SH/Sapling), `0xC0`/`0xE0`/`0xE1`/`0xE2` metadata checks, and canonical round-trip re-encoding.
- ZIP-320 TEX encoder/decoder and `t1`/`tm` conversion.
- Strict ZIP-321 ABNF payment URI parser and round-trip builder (rejects unsupported `req-*`, padded base64url memos, memos on transparent/TEX addresses, leading-zero param indices, >8 decimal places, and >512-byte memos).
- Pure-stdlib HTTP/2 gRPC `CompactTxStreamer/GetLightdInfo` probe comparing tip height, consensus branch ID, backend subversion, and `pqTransparentSupport` / `pqCompactSupport` flags across live public mainnet/testnet servers and three independent REST indexers (`zcashinfo.com`, `blockchair.com`, `openzcash.org`).
- Zero-dependency browser inspector (`docs/crypto_codec.js`) verified in Node against the same official `zcash/zcash-test-vectors` fixtures. Inputs stay strictly in browser memory.

## Install and CLI usage

Requires Python 3.10+. No third-party runtime packages are needed.

```bash
pip install -e .
zcash-ua-doctor lint "zu1..." --height 3716834 --json
zcash-ua-doctor tex t1V9mnyk5Z5cTNMCkLbaDwSskgJZucTLdgW
zcash-ua-doctor probe
```

Or run directly from the checkout:

```bash
python3 -m zcash_ua_doctor.cli lint "zcash:..." --json
python3 scripts/run_probe.py
```

## Conformance testing

All fixtures under `tests/vectors/` come directly from [zcash/zcash-test-vectors](https://github.com/zcash/zcash-test-vectors) (8 F4Jumble vectors, 60 R0 UAs, 60 R2 UAs, 20 R0 UFVKs, 20 R0 UIVKs, 20 R2 UFVK/UIVK/UA triplets, and 15 ZIP-320 TEX vectors).

```bash
python3 -m pytest -v
node scripts/test_js_codec.mjs
```

## Hourly telemetry

`.github/workflows/hourly-probe.yml` runs `scripts/run_probe.py` once per hour and commits updated `docs/data/status.json` and `docs/data/history.csv` snapshots served by GitHub Pages.

## License

MIT. Test vector fixtures keep their upstream license in `tests/vectors/LICENSE-zcash-test-vectors`.
