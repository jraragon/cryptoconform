// v8 validation suite -- V6 ground truth (spec v0.4): no contradictory row
// (tests/harness/v8/dv4-dv5.test.ts, coherence) and an inventory of every
// change since v7, checked here row by row against a snapshot of the v7 rows.
// The inventory is committed (signed) with the instrument; the validation
// report records it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { GROUND_TRUTH_RULES } from '../../../../harness/phase-c/ground-truth/types.js';

const here = (f: string) => new URL(f, import.meta.url);

/** Every v7 -> v8 change, with its reason. Nothing else may differ. */
export const GT_INVENTORY: Readonly<Record<string, string>> = {
  'GCM-AUTHENTICATION-BYPASS::TAG-TAMPER': 'DV-4: R_val accept -> reject (gcm.authentication); R_err withdrawn (D-050, GT-ERR-D050)',
  'GCM-AUTHENTICATION-BYPASS::AAD-TAMPER': 'DV-4: R_val accept -> reject (gcm.authentication); R_err withdrawn (D-050, GT-ERR-D050)',
  'GCM-AUTHENTICATION-BYPASS::IV-TAMPER': 'DV-4: R_val accept -> reject (gcm.authentication); R_err withdrawn (D-050, GT-ERR-D050)',
  'GCM-AUTHENTICATION-BYPASS::CIPHERTEXT-TAMPER': 'DV-4: R_val accept -> reject (gcm.authentication); R_err withdrawn (D-050, GT-ERR-D050)',
  'GCM-ARTIFACT-C-T-SWAP::default': 'DV-4: R_val accept -> reject (gcm.authentication); R_err withdrawn (D-050, GT-ERR-D050)',
  'GCM-ARTIFACT-STRUCTURE-CORRUPTION::default': 'DV-4: R_err withdrawn (D-050 names this class explicitly)',
  'PSS-VERIFY-MESSAGE-NORMALIZATION::default': 'DV-5: R_val not applicable (Design Freeze l.1216)',
  'GCM-AAD-IGNORED::default': 'S1.5 / Annex C: outcome normal -> reject (RFC 5116; the consumer declares a different AAD)',
  'RSA-SER-DER-EXPORT-DIVERGENCE::default': 'S1.5 / Annex C: the declared material is the valid frozen key (v7 n = 0xff01 was a validity probe)',
};

function currentRows(): Record<string, string> {
  const src = readFileSync(here('../../../../harness/phase-c/ground-truth/table.ts'), 'utf8');
  const out: Record<string, string> = {};
  for (const line of src.split('\n')) {
    const m = /^\s*\['([^']+)', (\{.*\})\],\s*$/.exec(line);
    if (m) out[m[1]!] = m[2]!;
  }
  return out;
}

test('V6: exactly the inventoried rows differ from v7; every row exists in both', () => {
  const v7 = (JSON.parse(readFileSync(here('./gt-v7-rows.json'), 'utf8')) as { rows: Record<string, string> }).rows;
  const v8 = currentRows();
  assert.equal(Object.keys(v7).length, 90);
  assert.deepEqual(Object.keys(v8).sort(), Object.keys(v7).sort());
  const changed = Object.keys(v8).filter((k) => v8[k] !== v7[k]).sort();
  assert.deepEqual(changed, Object.keys(GT_INVENTORY).sort());
});

test('V6: the one new rule is GT-ERR-D050, cited by exactly the six D-050 rows', () => {
  assert.ok('GT-ERR-D050' in GROUND_TRUTH_RULES);
  const v8 = currentRows();
  const citing = Object.keys(v8).filter((k) => v8[k]!.includes("'GT-ERR-D050'")).sort();
  assert.deepEqual(citing, Object.keys(GT_INVENTORY).filter((k) => GT_INVENTORY[k]!.includes('D-050')).sort());
});
