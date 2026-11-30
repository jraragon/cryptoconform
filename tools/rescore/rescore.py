#!/usr/bin/env python3
"""V10 -- independent re-scoring of a v8 run (Specification v0.4, sec. Validation).

Recomputes EVERY typed-relation verdict and every baseline verdict from the
persisted run file alone, and compares each with the recorded one. It does not
import, read or execute any of the TypeScript instrument: each rule below is
re-implemented from the frozen design (Design Freeze v0.6, Harness v0.26) and
the v8 specification. Python standard library only.

    python3 tools/rescore/rescore.py <run.json> [--report report.json]

Exit status 0 iff every verdict is reproduced; 1 otherwise; 2 on a malformed
input. The report lists every discrepancy with the observation identity.

Scope, stated honestly:
  * KAT references are recomputed independently for HKDF (hmac) and RSA
    serialization export (own DER writer). The standard library has no AES,
    so for GCM the KAT verdict is re-derived from the recorded reference and
    observed bytes, not from a recomputed reference.
  * R_interop relies on the run's transfer identity check (runTransfer aborts
    unless the consumer received exactly the producer's bytes); this script
    checks that both executions completed, are distinct, and that the producer
    emitted bytes.
"""

import hashlib
import hmac
import json
import re
import sys

# ---------------------------------------------------------------- vocabulary
CONTRACT_ERROR_CLASSES = {
    'invalid_parameter', 'unsupported', 'malformed_artifact', 'authentication_failure',
    'invalid_key', 'decryption_error', 'invalid_membership',
}
TOKEN = re.compile(r'^[A-Za-z][A-Za-z0-9_]*$')
BRACKET = re.compile(r'\[([A-Za-z_]+)\]')

PASS, FAIL, INSUFFICIENT = 'pass', 'fail', 'insufficient-evidence'


class InstrumentError(Exception):
    """The run recorded something an evaluator must refuse."""


def classify_sdk_error(detail):
    """DV-1: four cases (spec v0.4)."""
    if detail is None or detail.strip() == '':
        return ('acquisition-error', None)
    colon = detail.find(':')
    prefix = (detail if colon == -1 else detail[:colon]).strip()
    if not TOKEN.match(prefix):
        return ('instrument-error', prefix)
    b = BRACKET.search(detail)
    if b is not None and b.group(1) != prefix:
        return ('instrument-error', prefix)
    return ('contract-class', prefix) if prefix in CONTRACT_ERROR_CLASSES else ('foreign-class', prefix)


# ---------------------------------------------------------------- strict DER
class DerError(Exception):
    pass


def tlv(buf, off):
    """X.690 DER, the profile's subset: low tags, definite minimal lengths <= 4 bytes."""
    if off >= len(buf):
        raise DerError('end of buffer reading tag')
    tag = buf[off]
    if tag & 0x1f == 0x1f:
        raise DerError('multi-byte tag')
    pos = off + 1
    if pos >= len(buf):
        raise DerError('end of buffer reading length')
    first = buf[pos]
    pos += 1
    if first == 0x80:
        raise DerError('indefinite length')
    if first < 0x80:
        length = first
    else:
        n = first & 0x7f
        if n == 0 or n > 4 or pos + n > len(buf):
            raise DerError('bad long-form length')
        length = int.from_bytes(buf[pos:pos + n], 'big')
        if length < 0x80 or (n > 1 and buf[pos] == 0):
            raise DerError('non-minimal length')
        pos += n
    if pos + length > len(buf):
        raise DerError('length exceeds buffer')
    return {'tag': tag, 'content': buf[pos:pos + length], 'next': pos + length}


def children(t, exact=None):
    if t['tag'] != 0x30:
        raise DerError('not a SEQUENCE')
    out, off, c = [], 0, t['content']
    while off < len(c):
        x = tlv(c, off)
        out.append(x)
        off = x['next']
    if exact is not None and len(out) != exact:
        raise DerError('child count')
    return out


def der_int(t):
    if t['tag'] != 0x02:
        raise DerError('not INTEGER')
    c = t['content']
    if len(c) == 0:
        raise DerError('empty INTEGER')
    if len(c) > 1 and c[0] == 0 and c[1] & 0x80 == 0:
        raise DerError('non-minimal INTEGER')
    if c[0] & 0x80:
        raise DerError('negative INTEGER')
    return int.from_bytes(c, 'big')


def bitstring(t):
    if t['tag'] != 0x03 or len(t['content']) == 0 or t['content'][0] != 0:
        raise DerError('not a whole-byte BIT STRING')
    return t['content'][1:]


def octets(t):
    if t['tag'] != 0x04:
        raise DerError('not OCTET STRING')
    return t['content']


def inner_exact(b):
    t = tlv(b, 0)
    if t['next'] != len(b):
        raise DerError('inner trailing bytes')
    return t


OID_RSA = bytes.fromhex('2a864886f70d010101')
OID_EC = bytes.fromhex('2a8648ce3d0201')
OID_P256 = bytes.fromhex('2a8648ce3d030107')


def is_oid(t, v):
    return t['tag'] == 0x06 and t['content'] == v


def is_null(t):
    return t['tag'] == 0x05 and len(t['content']) == 0


# ---------------------------------------------------------------- RepOK / Material
def rsa_parse(a, direction):
    """RepOK and material of an RSA SPKI / PrivateKeyInfo (spec of R_ser)."""
    try:
        rep = True
        outer = tlv(a, 0)
        if outer['next'] != len(a):
            rep = False
        ch = children(outer)
        if len(ch) == 2 and ch[1]['tag'] == 0x03:
            role, alg, payload = 'public', ch[0], ch[1]
        elif len(ch) == 3 and ch[0]['tag'] == 0x02 and ch[2]['tag'] == 0x04:
            role, alg, payload = 'private', ch[1], ch[2]
            if der_int(ch[0]) != 0:
                rep = False
        else:
            return False, None
        try:
            ac = children(alg)
        except DerError:
            return False, None
        if len(ac) < 1 or len(ac) > 2 or not is_oid(ac[0], OID_RSA):
            rep = False
        if direction == 'export':
            if len(ac) != 2 or not is_null(ac[1]):
                rep = False
        elif len(ac) == 2 and not is_null(ac[1]):
            rep = False
        if role == 'public':
            ints = children(inner_exact(bitstring(payload)), 2)
            return rep, {'role': 'public', 'n': der_int(ints[0]), 'e': der_int(ints[1])}
        ints = children(inner_exact(octets(payload)), 9)
        if der_int(ints[0]) != 0:
            rep = False
        names = ['n', 'e', 'd', 'p', 'q', 'dP', 'dQ', 'qInv']
        return rep, dict({'role': 'private'}, **{k: der_int(ints[i + 1]) for i, k in enumerate(names)})
    except DerError:
        return False, None


def ec_point(b):
    if len(b) != 65 or b[0] != 4:
        return None
    return b[1:33], b[33:65]


def ec_parse(a):
    try:
        rep = True
        outer = tlv(a, 0)
        if outer['next'] != len(a):
            rep = False
        ch = children(outer)
        if len(ch) == 2 and ch[1]['tag'] == 0x03:
            role, alg, payload = 'public', ch[0], ch[1]
        elif len(ch) == 3 and ch[0]['tag'] == 0x02 and ch[2]['tag'] == 0x04:
            role, alg, payload = 'private', ch[1], ch[2]
            if der_int(ch[0]) != 0:
                rep = False
        else:
            return False, None
        try:
            ac = children(alg, 2)
        except DerError:
            return False, None
        if not is_oid(ac[0], OID_EC) or not is_oid(ac[1], OID_P256):
            rep = False
        if role == 'public':
            p = ec_point(bitstring(payload))
            if p is None:
                return False, None
            return rep, {'role': 'public', 'x': p[0], 'y': p[1]}
        ic = children(inner_exact(octets(payload)))
        if len(ic) < 2:
            return False, None
        if der_int(ic[0]) != 1:
            rep = False
        d = octets(ic[1])
        if len(d) != 32:
            rep = False
        params_seen = params_ok = pub_seen = False
        pub = None
        for c in ic[2:]:
            if c['tag'] == 0xa0:
                if params_seen:
                    rep = False
                params_seen = True
                try:
                    params_ok = is_oid(inner_exact(c['content']), OID_P256)
                except DerError:
                    params_ok = False
            elif c['tag'] == 0xa1:
                if pub_seen:
                    rep = False
                pub_seen = True
                try:
                    pub = ec_point(bitstring(inner_exact(c['content'])))
                except DerError:
                    pub = None
            else:
                rep = False
        if not params_seen or not params_ok or not pub_seen or pub is None:
            rep = False
        if pub is None:
            return rep, None
        return rep, {'role': 'private', 'd': bytes(d), 'x': pub[0], 'y': pub[1]}
    except DerError:
        return False, None


def fixed32(hexint):
    v = int(hexint, 16)
    return v.to_bytes(32, 'big')


def gcm_rep(a):
    return len(a) >= 29 and a[0] == 1


def ser_check(ex_by_id, insp, execution):
    """(repOK, materialOK) for one R_ser observation, from what it examined."""
    op, direction = insp['operation'], insp['direction']
    art = bytes.fromhex(insp['artifactHex']) if insp.get('artifactHex') else None
    exp = insp['expected']
    if art is None:
        return None, None
    if op == 'gcm' and direction == 'decrypt':
        base = bytes.fromhex(exp['artifactHex']) if exp.get('artifactHex') else None
        return gcm_rep(art), (None if base is None else art == base)
    if op == 'gcm' and direction == 'encrypt':
        if not gcm_rep(art):
            return False, None
        aux_id = insp.get('auxiliaryExecutionId')
        if aux_id is None or exp.get('plaintextHex') is None:
            return True, None
        aux = ex_by_id[aux_id]
        ok = (aux['executionStatus'] == 'completed' and aux['outcome']['kind'] == 'accept'
              and (aux.get('output') or {}).get('bytes') == exp['plaintextHex'])
        return True, ok
    if op == 'rsa-ser':
        rep, mat = rsa_parse(art, 'export' if direction == 'export' else 'import')
        if exp['kind'] == 'rsa-material':
            want = {'role': exp['role']}
            keys = ['n', 'e'] if exp['role'] == 'public' else ['n', 'e', 'd', 'p', 'q', 'dP', 'dQ', 'qInv']
            for k in keys:
                want[k] = int(exp[k], 16)
        else:
            _, want = rsa_parse(bytes.fromhex(exp['artifactHex']), 'import') if exp.get('artifactHex') else (None, None)
        if mat is None or want is None:
            return rep, None
        return rep, mat == want
    if op == 'ec-ser':
        rep, mat = ec_parse(art)
        if exp['kind'] == 'ec-material':
            want = {'role': exp['role'], 'x': fixed32(exp['x']), 'y': fixed32(exp['y'])}
            if exp['role'] == 'private':
                want['d'] = fixed32(exp['d'])
        else:
            _, want = ec_parse(bytes.fromhex(exp['artifactHex'])) if exp.get('artifactHex') else (None, None)
        if mat is None or want is None:
            return rep, None
        same = mat['role'] == want['role'] and mat['x'] == want['x'] and mat['y'] == want['y']
        if same and mat['role'] == 'private':
            same = mat['d'] == want['d']
        return rep, same
    raise InstrumentError(f'R_ser on {op}')


# ---------------------------------------------------------------- relations
def st(state):
    return {'conformant': PASS, 'divergent': FAIL}.get(state, INSUFFICIENT)


def r_byte(ex, o):
    left, right = (ex[i] for i in o['participants'][:2])
    if left['subject']['backend']['family'] == right['subject']['backend']['family']:
        raise InstrumentError('same-backend R_byte')
    lb = (left.get('output') or {}).get('bytes')
    rb = (right.get('output') or {}).get('bytes')
    if not (left['executionStatus'] == 'completed' and right['executionStatus'] == 'completed'
            and lb is not None and rb is not None):
        return INSUFFICIENT
    return PASS if lb == rb else FAIL


def r_val(ex, o):
    e = ex[o['participants'][0]]
    expected = json.loads(o['expectedRef'][len('validation:'):])
    if e['executionStatus'] != 'completed':
        return INSUFFICIENT
    if e['outcome']['kind'] != 'accept':
        observed = {'kind': 'reject'}
    elif expected['kind'] == 'verified':
        b = (e.get('output') or {}).get('bytes')
        if b not in ('true', 'false'):
            raise InstrumentError('verified without a boolean')
        observed = {'kind': 'verified', 'value': b == 'true'}
    else:
        observed = {'kind': 'accept'}
    if expected['kind'] != observed['kind']:
        return FAIL
    if expected['kind'] == 'verified':
        return PASS if expected['value'] == observed['value'] else FAIL
    return PASS


def r_err(ex, o):
    e = ex[o['participants'][0]]
    exp = o['expectedRef'][len('error-class:'):]
    exp = None if exp == 'none' else exp
    rejected = e['outcome']['kind'] == 'reject'
    observed = None
    if rejected:
        kind, token = classify_sdk_error(e['outcome'].get('detail'))
        if kind == 'instrument-error':
            raise InstrumentError(f'unclassifiable error detail {token!r}')
        observed = token if kind in ('contract-class', 'foreign-class') else None
    if not (e['executionStatus'] == 'completed' and rejected and exp is not None and observed is not None):
        return INSUFFICIENT
    return PASS if exp == observed else FAIL


def interop_projection(op, consumer):
    if consumer['outcome']['kind'] != 'accept':
        return ('rejection', None)
    out = consumer.get('output') or {}
    b = out.get('bytes')
    if b is None:
        return None
    if op == 'gcm':
        return ('authenticated-plaintext', b)
    if op == 'oaep':
        return ('recovered-plaintext', b)
    if op == 'pss':
        if b not in ('true', 'false'):
            raise InstrumentError('PSS verification without a boolean')
        return ('verification-result', b == 'true')
    if op in ('rsa-ser', 'ec-ser'):
        if out.get('kind') != 'import-material-check':
            return None
        if b not in ('preserved', 'diverged'):
            raise InstrumentError('import material check value')
        return ('imported-key-material', b)
    raise InstrumentError(f'interop on {op}')


def interop_expected(ref):
    if ref == 'reject':
        return ('rejection', None)
    for prefix, kind in (('authenticated-decrypt:', 'authenticated-plaintext'), ('recover-bytes:', 'recovered-plaintext')):
        if ref.startswith(prefix):
            return (kind, ref[len(prefix):])
    if ref == 'verify:true':
        return ('verification-result', True)
    if ref == 'import-material:declared':
        return ('imported-key-material', 'preserved')
    raise InstrumentError(f'unknown interop expectation {ref!r}')


def r_interop(ex, o, op):
    if len(o['participants']) != 2 or o['participants'][0] == o['participants'][1]:
        raise InstrumentError('R_interop needs two distinct executions')
    producer, consumer = (ex[i] for i in o['participants'])
    if not (producer['executionStatus'] == 'completed' and consumer['executionStatus'] == 'completed'):
        return INSUFFICIENT
    if (producer.get('output') or {}).get('bytes') is None:
        raise InstrumentError('a transfer whose producer emitted nothing')
    observed = interop_projection(op, consumer)
    if observed is None:
        return INSUFFICIENT
    return PASS if observed == interop_expected(o['expectedRef']) else FAIL


def r_ser(ex, o):
    insp = json.loads(o['expectedRef'][len('ser:'):])
    e = ex[o['participants'][0]]
    rep, mat = ser_check(ex, insp, e)
    basis = insp['basis']
    rep_needed = basis in ('representation-conformance', 'both')
    mat_needed = basis in ('material-preservation', 'both')
    if e['executionStatus'] != 'completed':
        return INSUFFICIENT
    if (rep_needed and rep is False) or (mat_needed and mat is False):
        return FAIL
    if (rep_needed and rep is None) or (mat_needed and mat is None):
        return INSUFFICIENT
    return PASS


def r_cap(ex, o):
    probe = ex[o['participants'][0]]
    declared = json.loads(o['expectedRef'][len('capability:'):])['declared']
    if declared is None:
        raise InstrumentError('a domain claim is not contrasted by state')
    observed = 'supported' if probe['executionStatus'] == 'completed' and probe['outcome']['kind'] != 'reject' else 'unsupported'
    return PASS if declared['state'] == observed else FAIL


def operation_of(o):
    s = o['scope']
    return o.get('operation') or None


# ---------------------------------------------------------------- baselines
def b64int(v):
    return int(v['int'], 16)


def hkdf_ref(declared):
    req = declared.get('request', declared)
    h = {'SHA-256': hashlib.sha256, 'SHA-384': hashlib.sha384, 'SHA-512': hashlib.sha512}[declared.get('effectiveHash', 'SHA-256')]
    salt = bytes.fromhex(req['salt']['hex']) if req.get('salt') else b''
    ikm = bytes.fromhex(req['ikm']['hex'])
    info = bytes.fromhex(req['info']['hex']) if req.get('info') else b''
    if len(salt) == 0:
        salt = b'\x00' * h().digest_size
    prk = hmac.new(salt, ikm, h).digest()
    okm, t, i = b'', b'', 1
    while len(okm) < req['length']:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        okm += t
        i += 1
    return okm[:req['length']].hex()


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def der(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def der_uint(v):
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return der(0x02, b)


def rsa_export_ref(declared):
    m = declared.get('material', declared)
    alg = der(0x30, der(0x06, OID_RSA) + der(0x05, b''))
    if m['role'] == 'public':
        inner = der(0x30, der_uint(b64int(m['n'])) + der_uint(b64int(m['e'])))
        return der(0x30, alg + der(0x03, b'\x00' + inner)).hex()
    ints = der_uint(0) + b''.join(der_uint(b64int(m[k])) for k in ['n', 'e', 'd', 'p', 'q', 'dP', 'dQ', 'qInv'])
    return der(0x30, der_uint(0) + alg + der(0x04, der(0x30, ints))).hex()


def rescore_baselines(run, report):
    bl = run['baselines']
    ex = {e['executionId']: e for e in bl['executions']}
    for r in bl['records']:
        ident = f"{r['baseline']}|{r['mutationId']}|{r['stimulusInstanceId']}|{r['backend']}"
        if r['verdict'] == 'n/a':
            continue
        if r['baseline'] == 'kat':
            ref, obs = r['reference'], r['observed']
            if r['operation'] == 'hkdf':
                recomputed = hkdf_ref(r['declared'])
                if recomputed != ref.get('outputHex'):
                    report['discrepancies'].append({'id': ident, 'what': 'KAT reference', 'recorded': ref.get('outputHex'), 'recomputed': recomputed})
            if r['operation'] == 'rsa-ser' and r.get('direction') == 'export':
                recomputed = rsa_export_ref(r['declared'])
                if recomputed != ref.get('outputHex'):
                    report['discrepancies'].append({'id': ident, 'what': 'KAT reference', 'recorded': ref.get('outputHex'), 'recomputed': recomputed})
            e = ex[r['executionIds'][0]]
            accepted = e['outcome']['kind'] == 'accept'
            out = (e.get('output') or {}).get('bytes')
            if accepted != obs['accepted'] or (accepted and out != obs.get('outputHex')):
                report['discrepancies'].append({'id': ident, 'what': 'KAT observed differs from its execution'})
            differs = accepted != ref['accepted'] or (accepted and out != ref.get('outputHex'))
            verdict = 'detects' if differs else 'silent'
        else:
            o = {'participants': r['executionIds'], 'expectedRef': r['expectedRef']}
            status = r_interop(ex, o, r['operation'])
            verdict = {PASS: 'silent', FAIL: 'detects'}.get(status, 'indeterminate')
        report['baselines'] += 1
        if verdict != r['verdict']:
            report['discrepancies'].append({'id': ident, 'what': 'baseline verdict', 'recorded': r['verdict'], 'recomputed': verdict})


# ---------------------------------------------------------------- driver
RELATIONS = {'R_byte': r_byte, 'R_val': r_val, 'R_err': r_err, 'R_ser': r_ser, 'R_cap': r_cap}


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    run = json.load(open(argv[1], encoding='utf-8'))
    bundle = run['evidenceBundle']
    ex = {e['executionId']: e for e in bundle['executions']}
    op_of_exec = {e['executionId']: e['operation'] for e in bundle['executions']}
    report = {'run': run.get('runId'), 'observations': 0, 'baselines': 0, 'discrepancies': [], 'instrumentErrors': []}
    for o in bundle['observations']:
        ident = f"{o['context'].get('mutationId')}|{o['context'].get('stimulusInstanceId')}|{o['relation']}|{json.dumps(o['scope'], sort_keys=True)}"
        try:
            if o['relation'] == 'R_interop':
                status = r_interop(ex, o, op_of_exec[o['participants'][0]])
            else:
                status = RELATIONS[o['relation']](ex, o)
        except (InstrumentError, KeyError, ValueError) as err:
            report['instrumentErrors'].append({'id': ident, 'error': repr(err)})
            continue
        report['observations'] += 1
        if status != o['status']:
            report['discrepancies'].append({'id': ident, 'recorded': o['status'], 'recomputed': status})
    if 'baselines' in run:
        rescore_baselines(run, report)
    ok = not report['discrepancies'] and not report['instrumentErrors']
    report['result'] = 'REPRODUCED' if ok else 'DISCREPANCIES'
    if '--report' in argv:
        json.dump(report, open(argv[argv.index('--report') + 1], 'w', encoding='utf-8'), indent=1)
    print(f"{report['result']}: {report['observations']} observations and {report['baselines']} baseline verdicts recomputed; "
          f"{len(report['discrepancies'])} discrepancies, {len(report['instrumentErrors'])} instrument errors")
    for d in (report['discrepancies'] + report['instrumentErrors'])[:20]:
        print('  ', json.dumps(d)[:300])
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
