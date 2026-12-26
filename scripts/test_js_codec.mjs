import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { f4jumbleInv, lintTex, lintUnified, lintUri } from "../docs/crypto_codec.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vecDir = path.join(__dirname, "..", "tests", "vectors");
const load = (name) => JSON.parse(fs.readFileSync(path.join(vecDir, name), "utf8")).slice(2);

let passed = 0;

// 1. F4Jumble^-1
for (const [normalHex, jumbledHex] of load("f4jumble.json")) {
  const out = Buffer.from(f4jumbleInv(Buffer.from(jumbledHex, "hex"))).toString("hex");
  assert.equal(out, normalHex, "f4jumbleInv mismatch");
  passed++;
}

// 2. ZIP-316 R0 UAs
for (const row of load("unified_address.json")) {
  const res = lintUnified(row[6]);
  assert.equal(res.valid, true, `R0 UA invalid: ${JSON.stringify(res.issues)}`);
  assert.equal(res.revision, 0);
  passed++;
}

// 3. ZIP-316 R2 UAs
for (const row of load("unified_address_r2.json")) {
  const res = lintUnified(row[6], 0);
  assert.equal(res.valid, true, `R2 UA invalid: ${JSON.stringify(res.issues)}`);
  assert.equal(res.revision, 2);
  passed++;
}

// 4. R0 UFVK + UIVK
for (const row of load("unified_full_viewing_keys.json")) {
  const res = lintUnified(row[5]);
  assert.equal(res.valid, true, `R0 UFVK invalid: ${JSON.stringify(res.issues)}`);
  passed++;
}
for (const row of load("unified_incoming_viewing_keys.json")) {
  const res = lintUnified(row[5]);
  assert.equal(res.valid, true, `R0 UIVK invalid: ${JSON.stringify(res.issues)}`);
  passed++;
}

// 5. R2 UFVK + UIVK + derived UA
for (const row of load("unified_viewing_keys_r2.json")) {
  assert.equal(lintUnified(row[6], 0).valid, true, "R2 UFVK invalid");
  assert.equal(lintUnified(row[11], 0).valid, true, "R2 UIVK invalid");
  assert.equal(lintUnified(row[16], 0).valid, true, "R2 derived UA invalid");
  passed += 3;
}

// 6. ZIP-320 TEX
for (const row of load("zip_0320.json")) {
  const res = lintTex(row[2]);
  assert.equal(res.valid, true, `TEX invalid: ${JSON.stringify(res.issues)}`);
  assert.equal(res.equivalent_t1, row[0]);
  passed++;
}

// 7. ZIP-321 negative & positive checks
const sampleR2 = load("unified_address_r2.json")[0][6];
const sampleTex = load("zip_0320.json")[0][2];
const memo = Buffer.from("Hello ZCG").toString("base64url");
assert.equal(lintUri(`zcash:${sampleR2}?amount=1.25&memo=${memo}&label=Demo`).valid, true);
assert.equal(lintUri(`zcash:${sampleR2}?req-unknown=1`).valid, false);
assert.equal(lintUri(`zcash:${sampleTex}?amount=0.5&memo=${memo}`).valid, false);
passed += 3;

console.log(`JS codec cross-verification PASSED: ${passed} checks`);
