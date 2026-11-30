// v8 / DV-1 -- classification of the error reported by an SDK-path execution.
//
// Defect fixed: v7's resolve-glue passed `execution.outcome.detail` verbatim
// as observedErrorClass. The SDK layer reports rejections as
//
//     <class>: <message>                         (native-CLI SDK wrappers)
//     <class>: [<class>] <message> (clauses: ..) (SdkContractError via Chromium)
//
// and R_err compares by exact equality with a bare class name, so every
// rejection carrying a message was scored divergent even when the class was
// the expected one (18 classes in run paper4-m4-v7-run-001).
//
// v8 specification v0.4 (DV-1) distinguishes four cases. None of them turns
// an unknown class into insufficient evidence by default:
//
//   acquisition-error  rejection with no detail at all: the evidence needed to
//                      classify the error was not acquired. R_err receives no
//                      observed class -> insufficient-evidence, which the
//                      aggregator refuses to aggregate (the run stops loudly).
//   contract-class     the prefix is one of the closed SDK error classes ->
//                      compared with the expected class.
//   foreign-class      a well-formed class token that is NOT in the contract's
//                      error model (e.g. a native 'DataError' leaking through
//                      the SDK layer). This IS an observable contract violation:
//                      it is passed to R_err, which scores it divergent.
//   instrument-error   the detail cannot be parsed, or a bracketed class
//                      disagrees with the prefix. This is a harness defect, not
//                      a provider outcome: the caller must abort.
//
// The closed set mirrors `SdkErrorClass` in src/contract/errors.ts. It is
// duplicated here, not imported, because the phase-c glue must not import
// from src/contract (gate in m352-orchestrator-integration.test.ts); a v8
// test holds the two equal.

export const SDK_ERROR_CLASSES = Object.freeze([
  'invalid_parameter',
  'unsupported',
  'malformed_artifact',
  'authentication_failure',
  'invalid_key',
  'decryption_error',
  'invalid_membership',
] as const);

export type SdkErrorClassToken = (typeof SDK_ERROR_CLASSES)[number];

export type ErrorClassification =
  | { readonly kind: 'acquisition-error' }
  | { readonly kind: 'contract-class'; readonly errorClass: SdkErrorClassToken }
  | { readonly kind: 'foreign-class'; readonly token: string }
  | { readonly kind: 'instrument-error'; readonly reason: string };

const CLASS_SET: ReadonlySet<string> = new Set(SDK_ERROR_CLASSES);
const TOKEN = /^[A-Za-z][A-Za-z0-9_]*$/;

export function classifySdkError(detail: string | undefined): ErrorClassification {
  if (detail === undefined || detail.trim() === '') return { kind: 'acquisition-error' };
  const colon = detail.indexOf(':');
  const prefix = (colon === -1 ? detail : detail.slice(0, colon)).trim();
  if (!TOKEN.test(prefix)) {
    return { kind: 'instrument-error', reason: `unparseable error detail prefix ${JSON.stringify(prefix.slice(0, 40))}` };
  }
  const bracket = /\[([A-Za-z_]+)\]/.exec(detail);
  if (bracket !== null && bracket[1] !== prefix) {
    return { kind: 'instrument-error', reason: `bracketed class [${bracket[1]}] disagrees with prefix '${prefix}'` };
  }
  return CLASS_SET.has(prefix)
    ? { kind: 'contract-class', errorClass: prefix as SdkErrorClassToken }
    : { kind: 'foreign-class', token: prefix };
}
