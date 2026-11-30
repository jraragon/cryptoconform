#!/usr/bin/env python3
"""V10 control -- the re-scorer must NOT agree with tampered evidence.

Applies one tamper per kind to a copy of a run file and checks that
rescore.py reports a discrepancy (or an instrument error) for each. A
re-scorer that agreed with everything would pass V10 vacuously; this is the
guard against that.

    python3 tools/rescore/sensitivity.py <run.json>
"""

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rescore  # noqa: E402


def run_rescore(run):
    bundle = run['evidenceBundle']
    ex = {e['executionId']: e for e in bundle['executions']}
    op_of = {e['executionId']: e['operation'] for e in bundle['executions']}
    bad = 0
    for o in bundle['observations']:
        try:
            if o['relation'] == 'R_interop':
                s = rescore.r_interop(ex, o, op_of[o['participants'][0]])
            else:
                s = rescore.RELATIONS[o['relation']](ex, o)
        except Exception:  # an instrument error is also a detection
            bad += 1
            continue
        if s != o['status']:
            bad += 1
    rep = {'discrepancies': [], 'baselines': 0}
    try:
        rescore.rescore_baselines(run, rep)
    except Exception:
        bad += 1
    return bad + len(rep['discrepancies'])


def first(obs, relation, status=None, pred=lambda o: True):
    for o in obs:
        if o['relation'] == relation and (status is None or o['status'] == status) and pred(o):
            return o
    raise SystemExit(f'no {relation} {status} observation to tamper')


def main(path):
    base = json.load(open(path, encoding='utf-8'))
    assert run_rescore(base) == 0, 'the untampered run must reproduce'
    cases = []

    def case(name, fn):
        r = copy.deepcopy(base)
        fn(r)
        cases.append((name, run_rescore(r)))

    obs = lambda r: r['evidenceBundle']['observations']
    exe = lambda r: {e['executionId']: e for e in r['evidenceBundle']['executions']}

    flip = {'pass': 'fail', 'fail': 'pass'}
    for rel in ['R_byte', 'R_val', 'R_err', 'R_ser', 'R_cap', 'R_interop']:
        case(f'{rel}: recorded status flipped', lambda r, rel=rel: first(obs(r), rel).__setitem__('status', flip[first(obs(r), rel)['status']]))

    def byte_output(r):
        o = first(obs(r), 'R_byte', 'pass')
        e = exe(r)[o['participants'][1]]
        b = e['output']['bytes']
        e['output']['bytes'] = ('0' if b[0] != '0' else '1') + b[1:]
    case('R_byte: one output byte altered', byte_output)

    def err_detail(r):
        o = first(obs(r), 'R_err', 'pass')
        e = exe(r)[o['participants'][0]]
        cls = 'invalid_key' if 'invalid_key' not in (e['outcome'].get('detail') or '') else 'invalid_parameter'
        e['outcome']['detail'] = f'{cls}: tampered'
    case('R_err: rejection class altered', err_detail)

    def val_outcome(r):
        o = first(obs(r), 'R_val', 'pass', lambda o: 'reject' in o['expectedRef'])
        exe(r)[o['participants'][0]]['outcome'] = {'kind': 'accept'}
    case('R_val: a rejection turned into an acceptance', val_outcome)

    def interop_value(r):
        o = first(obs(r), 'R_interop', 'pass', lambda o: o['expectedRef'].startswith('recover-bytes:'))
        c = exe(r)[o['participants'][1]]
        c['output']['bytes'] = c['output']['bytes'][:-2] + ('00' if c['output']['bytes'][-2:] != '00' else '01')
    case('R_interop: recovered plaintext altered', interop_value)

    def ser_artifact(r):
        o = first(obs(r), 'R_ser', 'pass', lambda o: '"rsa-ser"' in o['expectedRef'])
        insp = json.loads(o['expectedRef'][4:])
        insp['artifactHex'] = insp['artifactHex'] + '00'  # trailing byte: not exact DER consumption
        o['expectedRef'] = 'ser:' + json.dumps(insp)
    case('R_ser: RSA artifact given a trailing byte', ser_artifact)

    # GCM RepOK is structural only (version, minimum length); its material is
    # checked through the auxiliary decrypt, so THAT is what must be altered.
    def ser_gcm_aux(r):
        o = first(obs(r), 'R_ser', 'pass', lambda o: '"encrypt"' in o['expectedRef'])
        aux = exe(r)[json.loads(o['expectedRef'][4:])['auxiliaryExecutionId']]
        b = aux['output']['bytes']
        aux['output']['bytes'] = ('0' if b[0] != '0' else '1') + b[1:]
    case('R_ser: GCM auxiliary decrypt output altered', ser_gcm_aux)

    def cap_declared(r):
        o = first(obs(r), 'R_cap', 'pass')
        d = json.loads(o['expectedRef'][len('capability:'):])
        d['declared']['state'] = 'unsupported' if d['declared']['state'] == 'supported' else 'supported'
        o['expectedRef'] = 'capability:' + json.dumps(d)
    case('R_cap: declared state altered', cap_declared)

    def kat_ref(r):
        rec = next(x for x in r['baselines']['records'] if x['baseline'] == 'kat' and x['operation'] == 'hkdf')
        h = rec['reference']['outputHex']
        rec['reference']['outputHex'] = ('0' if h[0] != '0' else '1') + h[1:]
    case('KAT: HKDF reference altered (independently recomputed)', kat_ref)

    def rt_verdict(r):
        rec = next(x for x in r['baselines']['records'] if x['baseline'] == 'round-trip' and x['verdict'] == 'silent')
        rec['verdict'] = 'detects'
    case('Round-trip: verdict flipped', rt_verdict)

    ok = True
    for name, n in cases:
        print(f"{'DETECTED' if n > 0 else 'MISSED  '}  {name}  ({n})")
        ok = ok and n > 0
    print('SENSITIVE' if ok else 'INSENSITIVE')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
