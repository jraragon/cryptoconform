// v8 -- the current Required population and plan figures, in ONE place.
//
// v7 froze these numbers as literals in about twenty test files. Each v8 step
// that legitimately changes the population (a corrected ground-truth row, a
// stimulus executed by the right operation) would otherwise rewrite the same
// literals everywhere. The tests now read them from here; every change is a
// diff of this file, with its reason in the history below.
//
// History (Required = non-interop + directed transfers):
//   v7 (as published)  886 = 670 + 216
//   v8 S1.3 DV-4/DV-5  871 = 649 + 222   -18 R_err (D-050), -3 R_val (PSS-VERIFY N/A), +6 R_interop (PSS-VERIFY)
//   v8 S1.4 DV-7/DV-8 1004 = 722 + 282   the ten validity stimuli become import artifacts and receive the
//                                        same relations as every other import-side artifact class
//                                        (-30 export R_val, +30 import R_val, +20 R_err, +30 R_ser, +60 R_interop);
//                                        the Chromium serialization R_err exception is withdrawn (+23 R_err)
//   v8 S1.5 M2        1013 = 725 + 288   Annex C campaign A: RSA-SER-DER-EXPORT declares the valid frozen key
//                                        (+3 R_byte, +3 R_ser, +6 R_interop, like its three writer siblings);
//                                        GCM-AAD-IGNORED's pre-registered outcome is rejection (-3 R_byte)

export const V8 = Object.freeze({
  planned: 1641,
  required: 1013,
  nonInterop: 725,
  interop: 288,
  requiredByRelation: Object.freeze({ R_byte: 42, R_val: 206, R_cap: 238, R_err: 116, R_interop: 288, R_ser: 123 }),
  interopByOperation: Object.freeze({ gcm: 66, oaep: 18, pss: 24, 'rsa-ser': 114, 'ec-ser': 66 }),
  notRequiredContractuallyNonEligible: 126,
  notRequiredStructurallyNonComparable: 468,
  notRequiredNotExecutable: 107,
  overlapNonEligibleAndNotExecutable: 32,
  overlapNonComparableAndNotExecutable: 41,
  overlapNonEligibleAndNonComparable: 0,
  notRequiredDistinct: 628,
  /** Plan entries: required-state + structurally-not-executable = planned. */
  requiredState: 1534,
  structurallyNotExecutable: 107,
  /** Wiring: operational + declarative = required. */
  operational: 995,
  declarative: 18,
  requiredBearingClasses: 73,
  /** H13: structural comparability table (pre-experimental). */
  h13: Object.freeze({
    R_byte: { applicable: 62, nonComparable: 48 },
    R_interop: { applicable: 81, nonComparable: 33 },
    R_ser: { applicable: 53, nonComparable: 12 },
    R_val: { applicable: 90, nonComparable: 18 },
    R_err: { applicable: 90, nonComparable: 48 },
    R_cap: { applicable: 90, nonComparable: 6 },
  }),
});
