/**
 * Zero-dependency offline Zcash codec & linter for browsers and Node.js.
 * Implements RFC 7693 BLAKE2b, SHA-256, Base58Check, BIP-350 Bech32m,
 * ZIP-316 F4Jumble^-1, R0/R2/PQ UA/UFVK/UIVK, ZIP-320 TEX, and ZIP-321 URIs.
 * Runs 100% locally in memory with zero network requests.
 */

const MASK64 = 0xffffffffffffffffn;

const BLAKE2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

const BLAKE2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

function readLE64(bytes, offset) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

function writeLE64(arr, offset, val) {
  let v = val;
  for (let i = 0; i < 8; i++) {
    arr[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function blake2bCompress(h, block, tLow, last) {
  const v = new Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2B_IV[i];
  }
  v[12] ^= BigInt(tLow);
  if (last) v[14] ^= MASK64;
  const m = new Array(16);
  for (let i = 0; i < 16; i++) m[i] = readLE64(block, i * 8);

  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24n);
    v[a] = (v[a] + v[b] + y) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63n);
  };

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

export function blake2b(input, outLen = 64, person = null) {
  const param = new Uint8Array(64);
  param[0] = outLen;
  param[1] = 0;
  param[2] = 1;
  param[3] = 1;
  if (person) {
    param.set(person.slice(0, 16), 48);
  }
  const h = BLAKE2B_IV.slice();
  for (let i = 0; i < 8; i++) h[i] ^= readLE64(param, i * 8);

  const block = new Uint8Array(128);
  let offset = 0;
  while (input.length - offset > 128) {
    block.set(input.subarray(offset, offset + 128));
    offset += 128;
    blake2bCompress(h, block, offset, false);
  }
  block.fill(0);
  block.set(input.subarray(offset));
  blake2bCompress(h, block, input.length, true);

  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) writeLE64(out, i * 8, h[i]);
  return out.slice(0, outLen);
}

// Compact pure-JS SHA-256 for Base58Check t1/t3 verification
const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(msg) {
  const len = msg.length;
  const padLen = ((len + 9 + 63) & ~63);
  const padded = new Uint8Array(padLen);
  padded.set(msg);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  const bitLen = len * 8;
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let i = 0; i < padLen; i += 64) {
    for (let j = 0; j < 16; j++) w[j] = view.getUint32(i + j * 4, false);
    for (let j = 16; j < 64; j++) {
      const s0 = rotr32(w[j - 15], 7) ^ rotr32(w[j - 15], 18) ^ (w[j - 15] >>> 3);
      const s1 = rotr32(w[j - 2], 17) ^ rotr32(w[j - 2], 19) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let j = 0; j < 64; j++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => ov.setUint32(idx * 4, val, false));
  return out;
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function b58EncodeCheck(payload) {
  const chk = sha256(sha256(payload)).slice(0, 4);
  const raw = new Uint8Array(payload.length + 4);
  raw.set(payload);
  raw.set(chk, payload.length);
  let num = 0n;
  for (const b of raw) num = (num << 8n) | BigInt(b);
  let out = "";
  while (num > 0n) {
    out = B58[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const b of raw) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out;
}

export function b58DecodeCheck(str) {
  if (!str) throw new Error("Empty Base58Check string");
  let num = 0n;
  for (const ch of str) {
    const idx = B58.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Base58 character '${ch}'`);
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let pad = 0;
  for (const ch of str) {
    if (ch === "1") pad++;
    else break;
  }
  const full = new Uint8Array(pad + bytes.length);
  full.set(bytes, pad);
  if (full.length < 4) throw new Error("Base58Check payload too short");
  const payload = full.slice(0, -4);
  const checksum = full.slice(-4);
  const expected = sha256(sha256(payload)).slice(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) throw new Error("Base58Check checksum mismatch");
  }
  return payload;
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function bech32Decode(str) {
  if (!str) return { error: "EMPTY_STRING", message: "Empty Bech32m string" };
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 33 || code > 126) return { error: "INVALID_CHAR", message: "Non-ASCII or whitespace character" };
  }
  const hasLower = str.toLowerCase() !== str;
  const hasUpper = str.toUpperCase() !== str;
  if (hasLower && hasUpper) return { error: "MIXED_CASE", message: "Mixed-case Bech32m string is forbidden" };
  const lower = str.toLowerCase();
  const pos = lower.lastIndexOf("1");
  if (pos < 1) return { error: "MISSING_SEPARATOR", message: "Missing separator '1' or empty HRP" };
  if (pos + 7 > lower.length) return { error: "TOO_SHORT", message: "Bech32m checksum truncated" };
  const hrp = lower.slice(0, pos);
  const data = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const val = CHARSET.indexOf(lower[i]);
    if (val === -1) return { error: "INVALID_DATA_CHAR", message: `Invalid character '${lower[i]}' at index ${i - pos - 1}` };
    data.push(val);
  }
  const chk = polymod(hrpExpand(hrp).concat(data));
  let encoding = null;
  if (chk === BECH32_CONST) encoding = "bech32";
  else if (chk === BECH32M_CONST) encoding = "bech32m";
  else return { error: "BAD_CHECKSUM", message: "Bech32m checksum verification failed" };
  return { hrp, words: data.slice(0, -6), encoding };
}

export function bech32Encode(hrp, words, encoding = "bech32m") {
  const c = encoding === "bech32m" ? BECH32M_CONST : BECH32_CONST;
  const p = polymod(hrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0])) ^ c;
  const chk = [];
  for (let i = 0; i < 6; i++) chk.push((p >>> (5 * (5 - i))) & 31);
  return hrp + "1" + words.concat(chk).map((d) => CHARSET[d]).join("");
}

export function convertBits(data, fromBits, toBits, pad = true) {
  let acc = 0, bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;
  for (const v of data) {
    if (v < 0 || (v >>> fromBits)) throw new Error("Value out of range");
    acc = ((acc << fromBits) | v) & maxAcc;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    throw new Error("Invalid trailing padding bits in Bech32m data");
  }
  return new Uint8Array(ret);
}

const enc = new TextEncoder();

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function f4H(i, u, lL) {
  const person = new Uint8Array(16);
  person.set(enc.encode("UA_F4Jumble_H"));
  person[13] = i;
  return blake2b(u, lL, person);
}

function f4G(i, u, lR) {
  const chunks = Math.ceil(lR / 64);
  const out = new Uint8Array(chunks * 64);
  for (let j = 0; j < chunks; j++) {
    const person = new Uint8Array(16);
    person.set(enc.encode("UA_F4Jumble_G"));
    person[13] = i;
    person[14] = j & 0xff;
    person[15] = (j >>> 8) & 0xff;
    out.set(blake2b(u, 64, person), j * 64);
  }
  return out.slice(0, lR);
}

export function f4jumbleInv(msg) {
  const lM = msg.length;
  if (lM < 48 || lM > 4194368) throw new Error(`F4Jumble length ${lM} outside [48, 4194368]`);
  const lL = Math.min(64, Math.floor(lM / 2));
  const lR = lM - lL;
  const c = msg.slice(0, lL);
  const d = msg.slice(lL);
  const y = xorBytes(c, f4H(1, d, lL));
  const x = xorBytes(d, f4G(1, y, lR));
  const a = xorBytes(y, f4H(0, x, lL));
  const b = xorBytes(x, f4G(0, a, lR));
  const out = new Uint8Array(lM);
  out.set(a, 0);
  out.set(b, lL);
  return out;
}

function parseCompactSize(buf, off) {
  if (off >= buf.length) throw new Error("Unexpected end reading CompactSize");
  const first = buf[off];
  if (first < 253) return [first, off + 1];
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (first === 253) {
    if (off + 3 > buf.length) throw new Error("Truncated 3-byte CompactSize");
    const v = view.getUint16(off + 1, true);
    if (v < 253) throw new Error(`Non-canonical CompactSize for ${v}`);
    return [v, off + 3];
  }
  if (first === 254) {
    if (off + 5 > buf.length) throw new Error("Truncated 5-byte CompactSize");
    const v = view.getUint32(off + 1, true);
    if (v <= 0xffff) throw new Error(`Non-canonical CompactSize for ${v}`);
    return [v, off + 5];
  }
  if (off + 9 > buf.length) throw new Error("Truncated 9-byte CompactSize");
  const lo = view.getUint32(off + 1, true);
  const hi = view.getUint32(off + 5, true);
  if (hi === 0) throw new Error("Non-canonical 9-byte CompactSize");
  return [Number((BigInt(hi) << 32n) | BigInt(lo)), off + 9];
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const HRP_INFO = {
  u: ["ua", 0, "mainnet"], utest: ["ua", 0, "testnet"], uregtest: ["ua", 0, "regtest"],
  zu: ["ua_zu", 2, "mainnet"], zutest: ["ua_zu", 2, "testnet"], zuregtest: ["ua_zu", 2, "regtest"],
  tu: ["ua_tu", 2, "mainnet"], tutest: ["ua_tu", 2, "testnet"], turegtest: ["ua_tu", 2, "regtest"],
  uview: ["ufvk", 0, "mainnet"], uviewtest: ["ufvk", 0, "testnet"], uviewregtest: ["ufvk", 0, "regtest"],
  uvf: ["ufvk", 2, "mainnet"], uvftest: ["ufvk", 2, "testnet"], uvfregtest: ["ufvk", 2, "regtest"],
  uivk: ["uivk", 0, "mainnet"], uivktest: ["uivk", 0, "testnet"], uivkregtest: ["uivk", 0, "regtest"],
  uvi: ["uivk", 2, "mainnet"], uvitest: ["uivk", 2, "testnet"], uviregtest: ["uivk", 2, "regtest"],
};

const TYPE_NAMES = {
  0x00: "Transparent P2PKH",
  0x01: "Transparent P2SH",
  0x02: "Sapling",
  0x03: "Orchard",
  0x04: "PQ Transparent (ZIP-273 format 0)",
  0xc0: "Viewing Key Birthday Height",
  0xc1: "Seed Fingerprint",
  0xc2: "Key Derivation Paths",
  0xe0: "Address Expiry Height",
  0xe1: "Address Expiry Time",
  0xe2: "PQ Index Mapping",
};

function typeLabel(tc) {
  if (tc in TYPE_NAMES) return TYPE_NAMES[tc];
  if (tc >= 0xfffa && tc <= 0xffff) return `Experimental (0x${tc.toString(16)})`;
  if (tc >= 0xe0 && tc <= 0xfc) return `Unknown MUST-understand Metadata (0x${tc.toString(16)})`;
  if (tc >= 0xc0 && tc <= 0xfc) return `Unknown Metadata (0x${tc.toString(16)})`;
  return `Unassigned/Unknown (0x${tc.toString(16)})`;
}

export function lintUnified(input, currentHeight = null) {
  const raw = input.trim();
  const issues = [];
  const dec = bech32Decode(raw);
  if (dec.error) {
    return { raw, valid: false, format: "zip316", issues: [{ severity: "error", code: dec.error, message: dec.message }], items: [] };
  }
  if (dec.encoding !== "bech32m") {
    issues.push({ severity: "error", code: "NOT_BECH32M", message: "ZIP-316 requires Bech32m encoding" });
  }
  const meta = HRP_INFO[dec.hrp];
  if (!meta) {
    issues.push({ severity: "error", code: "UNKNOWN_HRP", message: `Unrecognized ZIP-316 HRP '${dec.hrp}'` });
    return { raw, valid: false, format: "zip316", hrp: dec.hrp, issues, items: [] };
  }
  const [kind, revision, network] = meta;
  let jumbled;
  try {
    jumbled = convertBits(dec.words, 5, 8, false);
  } catch (err) {
    issues.push({ severity: "error", code: "BAD_PADDING_BITS", message: err.message });
    return { raw, valid: false, format: "zip316", hrp: dec.hrp, kind, revision, network, issues, items: [] };
  }
  let unpacked;
  try {
    unpacked = f4jumbleInv(jumbled);
  } catch (err) {
    issues.push({ severity: "error", code: "F4JUMBLE_ERROR", message: err.message });
    return { raw, valid: false, format: "zip316", hrp: dec.hrp, kind, revision, network, issues, items: [] };
  }
  const expectedPad = new Uint8Array(16);
  expectedPad.set(enc.encode(dec.hrp));
  const actualPad = unpacked.slice(-16);
  let padOk = true;
  for (let i = 0; i < 16; i++) if (expectedPad[i] !== actualPad[i]) padOk = false;
  if (!padOk) {
    issues.push({ severity: "error", code: "INVALID_PADDING", message: "Trailing 16-byte HRP padding mismatch" });
  }
  const tlv = unpacked.slice(0, -16);
  let off = 0, prevTc = -1;
  const seen = new Set();
  const items = [];
  while (off < tlv.length) {
    let tc, len;
    try {
      [tc, off] = parseCompactSize(tlv, off);
      [len, off] = parseCompactSize(tlv, off);
    } catch (err) {
      issues.push({ severity: "error", code: "COMPACTSIZE_ERROR", message: err.message });
      break;
    }
    if (off + len > tlv.length) {
      issues.push({ severity: "error", code: "TLV_TRUNCATED", message: `Item 0x${tc.toString(16)} truncated` });
      break;
    }
    const val = tlv.slice(off, off + len);
    off += len;
    if (seen.has(tc)) issues.push({ severity: "error", code: "DUPLICATE_TYPECODE", message: `Duplicate typecode 0x${tc.toString(16)}` });
    else if (tc <= prevTc) issues.push({ severity: "error", code: "NON_CANONICAL_ORDER", message: `Out-of-order typecode 0x${tc.toString(16)}` });
    seen.add(tc);
    prevTc = tc;
    const itemMeta = {};
    const dv = new DataView(val.buffer, val.byteOffset, val.byteLength);
    if (tc === 0xe0 && val.length === 4) itemMeta.expiry_height = dv.getUint32(0, true);
    if (tc === 0xe1 && val.length === 8) itemMeta.expiry_time = Number(dv.getBigUint64(0, true));
    if (tc === 0xc0 && val.length === 4) itemMeta.birthday_height = dv.getUint32(0, true);
    if (tc === 0x04 && kind.startsWith("ua") && val.length === 33) itemMeta.pq_scheme = val[0];
    items.push({ typecode: tc, typecode_hex: `0x${tc.toString(16).padStart(2, "0")}`, name: typeLabel(tc), length: len, value_hex: toHex(val), metadata: itemMeta });
  }
  const isUa = kind.startsWith("ua");
  const isVk = kind === "ufvk" || kind === "uivk";
  const hasShielded = seen.has(0x02) || seen.has(0x03);
  if (seen.has(0x00) && seen.has(0x01)) issues.push({ severity: "error", code: "P2PKH_AND_P2SH", message: "Cannot contain both P2PKH (0x00) and P2SH (0x01)" });
  if (kind === "ua_zu") {
    for (const bad of [0x00, 0x01, 0x04]) {
      if (seen.has(bad)) issues.push({ severity: "error", code: "ZU_FORBIDS_TRANSPARENT", message: `R2 'zu' forbids typecode 0x${bad.toString(16).padStart(2, "0")}` });
    }
  }
  if (revision === 0 && seen.has(0x04)) issues.push({ severity: "error", code: "R0_FORBIDS_PQ", message: "PQ typecode 0x04 requires Revision 2 HRP" });
  if (isUa && seen.has(0x04)) {
    for (const inc of [0x00, 0x01, 0x02]) {
      if (seen.has(inc)) issues.push({ severity: "error", code: "PQ_PAIRING_FORBIDDEN", message: `ZIP-273 forbids pairing PQ (0x04) with 0x${inc.toString(16).padStart(2, "0")}` });
    }
  }
  if (isUa && !hasShielded && !(kind === "ua_tu" && seen.has(0x04))) {
    issues.push({ severity: "error", code: "MISSING_SHIELDED_RECEIVER", message: "UA requires at least one shielded receiver" });
  }
  if (revision === 0 && isVk && !hasShielded) {
    issues.push({ severity: "error", code: "R0_VK_MISSING_SHIELDED", message: "R0 viewing key requires a shielded item" });
  }
  for (const it of items) {
    if (revision === 0 && it.typecode >= 0xe0 && it.typecode <= 0xfc) {
      issues.push({ severity: "error", code: "R0_MUST_UNDERSTAND_FORBIDDEN", message: `R0 forbids MUST-understand metadata ${it.typecode_hex}` });
    }
    if (it.typecode === 0xe0 && currentHeight && it.metadata.expiry_height && currentHeight > it.metadata.expiry_height) {
      issues.push({ severity: "warning", code: "ADDRESS_EXPIRED_HEIGHT", message: `Expired at height ${it.metadata.expiry_height} (tip ${currentHeight})` });
    }
    if (it.typecode === 0xe1 && it.metadata.expiry_time && Math.floor(Date.now() / 1000) > it.metadata.expiry_time) {
      issues.push({ severity: "warning", code: "ADDRESS_EXPIRED_TIME", message: `Expired at Unix time ${it.metadata.expiry_time}` });
    }
  }
  if (isUa && (seen.has(0x00) || seen.has(0x01))) {
    issues.push({ severity: "warning", code: "TRANSPARENT_FALLBACK_RISK", message: "Contains transparent receiver; senders without shielded support may leak linkability" });
  }
  if (isUa && seen.has(0x02) && !seen.has(0x03)) {
    issues.push({ severity: "warning", code: "NO_ORCHARD_RECEIVER", message: "Contains Sapling without Orchard receiver" });
  }
  if (raw.toUpperCase() === raw) {
    issues.push({ severity: "info", code: "UPPERCASE_PRESENTATION", message: "Uppercase QR form is valid; canonical form is lowercase" });
  }
  return { raw, valid: !issues.some((i) => i.severity === "error"), format: "zip316", hrp: dec.hrp, kind, revision, network, padding_ok: padOk, items, issues };
}

export function lintTex(input) {
  const raw = input.trim();
  const issues = [];
  const dec = bech32Decode(raw);
  if (dec.error) return { raw, valid: false, format: "zip320", issues: [{ severity: "error", code: dec.error, message: dec.message }] };
  if (dec.encoding !== "bech32m") issues.push({ severity: "error", code: "NOT_BECH32M", message: "ZIP-320 requires Bech32m" });
  const map = { tex: ["mainnet", [0x1c, 0xb8]], textest: ["testnet", [0x1d, 0x25]], texregtest: ["regtest", null] };
  const entry = map[dec.hrp];
  if (!entry) return { raw, valid: false, format: "zip320", hrp: dec.hrp, issues: [{ severity: "error", code: "UNKNOWN_TEX_HRP", message: `Unknown TEX HRP '${dec.hrp}'` }] };
  let p2pkh;
  try {
    p2pkh = convertBits(dec.words, 5, 8, false);
  } catch (err) {
    return { raw, valid: false, format: "zip320", hrp: dec.hrp, issues: [{ severity: "error", code: "BAD_PADDING_BITS", message: err.message }] };
  }
  if (p2pkh.length !== 20) issues.push({ severity: "error", code: "INVALID_P2PKH_LENGTH", message: `Expected 20 bytes, got ${p2pkh.length}` });
  let equivalentT1 = null;
  if (entry[1] && p2pkh.length === 20) {
    const payload = new Uint8Array(22);
    payload.set(entry[1], 0);
    payload.set(p2pkh, 2);
    equivalentT1 = b58EncodeCheck(payload);
  }
  issues.push({ severity: "info", code: "TEX_TRANSPARENT_ONLY", message: "TEX addresses accept direct sends from transparent sources only" });
  return { raw, valid: !issues.some((i) => i.severity === "error"), format: "zip320", hrp: dec.hrp, network: entry[0], p2pkh_hex: toHex(p2pkh), equivalent_t1: equivalentT1, issues };
}

function decodeBase64UrlUnpadded(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("Memo must use unpadded base64url (no +, /, =)");
  if (s.length % 4 === 1) throw new Error("Invalid base64url length");
  const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function lintUri(input, currentHeight = null) {
  const raw = input.trim();
  const issues = [];
  if (!raw.toLowerCase().startsWith("zcash:")) {
    return { raw, valid: false, format: "zip321", payments: [], issues: [{ severity: "error", code: "BAD_SCHEME", message: "URI must start with 'zcash:'" }] };
  }
  const rest = raw.slice(6);
  const qIdx = rest.indexOf("?");
  const addrPart = qIdx === -1 ? rest : rest.slice(0, qIdx);
  const query = qIdx === -1 ? "" : rest.slice(qIdx + 1);
  if (query.includes("?")) issues.push({ severity: "error", code: "EXTRA_QUESTION_MARK", message: "Unencoded '?' inside query string" });
  const grouped = new Map();
  const seenKeys = new Set();
  if (addrPart) {
    if (!/^[A-Za-z0-9]+$/.test(addrPart)) issues.push({ severity: "error", code: "INVALID_HIER_ADDR", message: "Invalid characters in path address" });
    grouped.set(null, { address: addrPart });
  }
  if (query) {
    for (const part of query.split("&")) {
      if (!part) continue;
      const eq = part.indexOf("=");
      const k = eq === -1 ? part : part.slice(0, eq);
      const v = eq === -1 ? "" : part.slice(eq + 1);
      if (seenKeys.has(k)) {
        issues.push({ severity: "error", code: "DUPLICATE_PARAM", message: `Duplicate parameter '${k}'` });
        continue;
      }
      seenKeys.add(k);
      let base = k, idx = null;
      const dot = k.indexOf(".");
      if (dot !== -1) {
        base = k.slice(0, dot);
        const idxStr = k.slice(dot + 1);
        if (!/^[1-9][0-9]{0,3}$/.test(idxStr)) {
          issues.push({ severity: "error", code: "INVALID_PARAM_INDEX", message: `Invalid paramindex '${idxStr}'` });
          continue;
        }
        idx = Number(idxStr);
      }
      if (base === "address" && idx === null && addrPart) {
        issues.push({ severity: "error", code: "DUPLICATE_ADDRESS_ZERO", message: "Path address and unindexed address= cannot both appear" });
        continue;
      }
      if (base.startsWith("req-") && base !== "req-asset") {
        issues.push({ severity: "error", code: "UNKNOWN_REQUIRED_PARAM", message: `Unsupported required parameter '${base}'` });
      }
      if (base === "amount") {
        if (!/^[0-9]+(?:\.[0-9]{1,8})?$/.test(v) || Number(v) <= 0 || Number(v) > 21000000) {
          issues.push({ severity: "error", code: "INVALID_AMOUNT", message: `Invalid ZEC amount '${v}'` });
        }
      }
      if (!grouped.has(idx)) grouped.set(idx, {});
      grouped.get(idx)[base] = v;
    }
  }
  const payments = [];
  for (const [idx, fields] of grouped.entries()) {
    if (!fields.address) {
      issues.push({ severity: "error", code: "MISSING_ADDRESS", message: `Payment ${idx ?? 0} missing address` });
      continue;
    }
    const addrLower = fields.address.toLowerCase();
    let addrType = "unknown";
    if (addrLower.startsWith("u1") || addrLower.startsWith("zu1") || addrLower.startsWith("tu1") || addrLower.startsWith("utest1") || addrLower.startsWith("zutest1") || addrLower.startsWith("tutest1")) {
      const r = lintUnified(fields.address, currentHeight);
      addrType = r.valid ? r.kind : "invalid_ua";
      if (!r.valid) issues.push({ severity: "error", code: "INVALID_PAYMENT_UA", message: `Payment ${idx ?? 0}: invalid ZIP-316 address` });
    } else if (addrLower.startsWith("tex1") || addrLower.startsWith("textest1")) {
      const r = lintTex(fields.address);
      addrType = r.valid ? "tex" : "invalid_tex";
      if (!r.valid) issues.push({ severity: "error", code: "INVALID_PAYMENT_TEX", message: `Payment ${idx ?? 0}: invalid TEX address` });
    } else if (addrLower.startsWith("zs1") || addrLower.startsWith("ztestsapling1")) {
      const r = bech32Decode(fields.address);
      addrType = r.error ? "invalid_sapling" : "sapling";
      if (r.error) issues.push({ severity: "error", code: "INVALID_PAYMENT_SAPLING", message: `Payment ${idx ?? 0}: invalid Sapling address` });
    } else if (/^(t1|t3|tm|t2)/.test(fields.address)) {
      try { b58DecodeCheck(fields.address); addrType = "transparent"; } catch { addrType = "invalid_transparent"; issues.push({ severity: "error", code: "INVALID_PAYMENT_TADDR", message: `Payment ${idx ?? 0}: invalid transparent address` }); }
    } else {
      issues.push({ severity: "error", code: "UNKNOWN_ADDRESS_FORMAT", message: `Payment ${idx ?? 0}: unrecognized address` });
    }
    let memoText = null, memoLen = null;
    if (fields.memo !== undefined) {
      if (addrType === "transparent" || addrType === "tex") {
        issues.push({ severity: "error", code: "MEMO_ON_TRANSPARENT", message: "ZIP-321 forbids memo on transparent/TEX address" });
      }
      try {
        const mb = decodeBase64UrlUnpadded(fields.memo);
        memoLen = mb.length;
        if (mb.length > 512) issues.push({ severity: "error", code: "MEMO_TOO_LONG", message: `Memo is ${mb.length} bytes (max 512)` });
        memoText = new TextDecoder("utf-8", { fatal: false }).decode(mb).replace(/\0+$/, "");
      } catch (err) {
        issues.push({ severity: "error", code: "INVALID_BASE64URL", message: err.message });
      }
    }
    payments.push({ index: idx, address: fields.address, address_type: addrType, amount: fields.amount ?? null, memo_len: memoLen, memo_text: memoText, label: fields.label ? decodeURIComponent(fields.label) : null, message: fields.message ? decodeURIComponent(fields.message) : null });
  }
  return { raw, valid: !issues.some((i) => i.severity === "error"), format: "zip321", payments, issues };
}

export function lintAuto(input, currentHeight = null) {
  const s = input.trim();
  if (s.toLowerCase().startsWith("zcash:")) return lintUri(s, currentHeight);
  if (/^(tex|textest|texregtest)1/i.test(s)) return lintTex(s);
  return lintUnified(s, currentHeight);
}
