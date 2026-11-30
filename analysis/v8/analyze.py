#!/usr/bin/env python3
"""CryptoConform v8 -- analysis of the scored run, as fixed by the analysis plan v0.1
(deposited at 10.5281/zenodo.24686169 before the scored run).

    python3 analysis/v8/analyze.py <scored-run.json> <out-dir>

Standard library only. Reads the verdicts of the bundle (their independent
reproduction by tools/rescore/rescore.py is a precondition) and the per-class
populations of analysis/v8/populations.json (Annex A of Specification v0.3).

Plan sections implemented: units and aggregation (§2), populations (§3),
metrics S1, S2, S3, C1, O1, D1 (§4), H1-H3, F1, F2 (§5).
"""
import collections
import itertools
import json
import os
import sys

RELATIONS = ['R_byte', 'R_interop', 'R_ser', 'R_val', 'R_err', 'R_cap']
HERE = os.path.dirname(os.path.abspath(__file__))


def load(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


# ------------------------------------------------------------------ §2 units
def origin(obs):
    """D7 rule (dimensions.py): direct iff the predicate is evaluated on the
    constructed stimulus (R_ser on import or decrypt)."""
    rel = obs['relation']
    if rel == 'R_byte':
        return 'cross-provider'
    if rel == 'R_cap':
        return 'manifest'
    if rel == 'R_ser':
        ref = obs.get('expectedRef') or ''
        if not ref.startswith('ser:'):
            raise SystemExit(f"R_ser observation {obs['observationId']} has no ser: expectedRef")
        direction = json.loads(ref[len('ser:'):])['direction']
        return 'direct' if direction in ('import', 'decrypt') else 'propagated'
    return 'propagated'


BY_EXECUTION = {'propagated', 'cross-provider'}


def scope_backends(scope):
    out = []
    for v in scope.values():
        if isinstance(v, dict) and 'family' in v:
            out.append(v['family'])
        elif isinstance(v, list):
            out += [x['family'] for x in v if isinstance(x, dict) and 'family' in x]
    return sorted(out)


def per_class(observations):
    """class -> relation -> {'applicable', 'statuses', 'fail_origins'}"""
    C = collections.defaultdict(lambda: collections.defaultdict(lambda: {'n': 0, 'statuses': collections.Counter(), 'fail_origins': set()}))
    for o in observations:
        c = C[o['context']['mutationId']][o['relation']]
        c['n'] += 1
        c['statuses'][o['status']] += 1
        if o['status'] == 'fail':
            c['fail_origins'].add(origin(o))
    return C


def detected(cell, by_execution_only=False):
    if cell is None or cell['n'] == 0:
        return False
    if by_execution_only:
        return bool(cell['fail_origins'] & BY_EXECUTION)
    return cell['statuses']['fail'] > 0


def spectrum(C, cls, by_execution_only=False):
    out = {}
    for r in RELATIONS:
        cell = C.get(cls, {}).get(r)
        if cell is None or cell['n'] == 0:
            out[r] = 'n/a'
        else:
            out[r] = 'D' if detected(cell, by_execution_only) else 'N'
    return out


# ------------------------------------------------------------------ analysis
def analyse(run, pops):
    obs = run['evidenceBundle']['observations']
    execs = {e['executionId']: e for e in run['evidenceBundle']['executions']}
    statuses = collections.Counter(o['status'] for o in obs)
    other = {k: v for k, v in statuses.items() if k not in ('pass', 'fail')}
    C = per_class(obs)
    classes = pops['classes']
    pop = lambda p: sorted(c for c, v in classes.items() if v['population'] == p)
    faithful = pop('faithful')
    unknown = sorted(set(C) - set(classes))
    if unknown:
        raise SystemExit(f'classes in the bundle without a population: {unknown}')
    R = {'run': {'runId': run['runId'], 'runKind': run['runKind'], 'instrumentSha256': run['instrumentSha256'],
                 'observations': len(obs), 'statuses': dict(statuses), 'not_pass_or_fail': other},
         'populations': {p: pop(p) for p in ('faithful', 'm2-non-representable', 'probe', 'non-executable')}}

    # S1 sensitivity per relation (faithful)
    S1 = {}
    for mode, ex in (('all', False), ('by_execution', True)):
        rows = {}
        for r in RELATIONS:
            app = [c for c in faithful if C.get(c, {}).get(r, {'n': 0})['n'] > 0]
            det = [c for c in app if detected(C[c][r], ex)]
            rows[r] = {'detected': len(det), 'applicable': len(app), 'detected_classes': det,
                       'not_detected_classes': sorted(set(app) - set(det))}
        union = [c for c in faithful if any(detected(C.get(c, {}).get(r), ex) for r in RELATIONS)]
        rows['union'] = {'detected': len(union), 'of': len(faithful), 'detected_classes': union,
                         'not_detected_classes': sorted(set(faithful) - set(union))}
        S1[mode] = rows
    R['S1'] = S1

    # S2 exclusive detections (faithful)
    S2 = {}
    for mode, ex in (('all', False), ('by_execution', True)):
        ex_list = []
        for c in faithful:
            rs = [r for r in RELATIONS if detected(C.get(c, {}).get(r), ex)]
            if len(rs) == 1:
                ex_list.append({'class': c, 'relation': rs[0]})
        S2[mode] = ex_list
    R['S2'] = S2
    R['matrix'] = {c: {'population': classes[c]['population'], 'all': spectrum(C, c), 'by_execution': spectrum(C, c, True),
                       'fail_origins': {r: sorted(C[c][r]['fail_origins']) for r in RELATIONS if c in C and r in C[c] and C[c][r]['fail_origins']},
                       'not_pass_or_fail': {r: {k: v for k, v in C[c][r]['statuses'].items() if k not in ('pass', 'fail')}
                                            for r in RELATIONS if c in C and r in C[c] and any(k not in ('pass', 'fail') for k in C[c][r]['statuses'])}}
                   for c in sorted(classes)}

    # S3 complementarity with the baselines (faithful)
    recs = run['baselines']['records']
    B = collections.defaultdict(lambda: {'kat': collections.Counter(), 'round-trip': collections.Counter()})
    for r in recs:
        B[r['mutationId']][r['baseline']][r['verdict']] += 1

    def bstate(c, b):
        cnt = B[c][b] if c in B else collections.Counter()
        if cnt['detects'] > 0:
            return 'detects'
        if cnt['silent'] > 0:
            return 'silent'
        if cnt['indeterminate'] > 0:
            return 'indeterminate'
        if cnt['n/a'] > 0:
            return 'n/a'
        return 'no-record'

    S3 = {}
    for mode, ex in (('all', False), ('by_execution', True)):
        per = {}
        for c in faithful:
            typed = any(detected(C.get(c, {}).get(r), ex) for r in RELATIONS)
            per[c] = {'typed': typed, 'kat': bstate(c, 'kat'), 'round_trip': bstate(c, 'round-trip')}
        def table(keys):
            t = collections.defaultdict(list)
            for c, v in per.items():
                bl = any(v[k] == 'detects' for k in keys)
                t[f"typed={'D' if v['typed'] else '-'} baseline={'D' if bl else '-'}"].append(c)
            return {k: sorted(v) for k, v in sorted(t.items())}
        S3[mode] = {'per_class': per, 'typed_vs_kat_or_rt': table(['kat', 'round_trip']),
                    'typed_vs_kat': table(['kat']), 'typed_vs_rt': table(['round_trip'])}
    R['S3'] = S3

    # C1 conformance of the probes
    C1 = {}
    for c in pop('probe'):
        rels = {}
        for r in RELATIONS:
            cell = C.get(c, {}).get(r)
            if cell is None or cell['n'] == 0:
                continue
            rels[r] = 'conformant' if cell['statuses'] == collections.Counter({'pass': cell['n']}) else 'divergent'
        fails = []
        for o in obs:
            if o['context']['mutationId'] == c and o['status'] == 'fail':
                paths = sorted({(execs[p].get('subject') or {}).get('path', '?') for p in o['participants'] if p in execs})
                fails.append({'relation': o['relation'], 'stimulus': o['context']['stimulusInstanceId'],
                              'backends': scope_backends(o['scope']), 'scope_kind': o['scope'].get('kind'),
                              'origin': origin(o), 'layer': paths})
        C1[c] = {'relations': rels, 'divergent_observations': fails}
    R['C1'] = C1

    # O1 observability
    executable = sorted(set(faithful) | set(pop('m2-non-representable')) | set(pop('probe')))
    with_required = sorted(c for c in classes if c in C)
    O1 = {}
    for mode, ex in (('all', False), ('by_execution', True)):
        obsable = [c for c in classes if any(detected(C.get(c, {}).get(r), ex) for r in RELATIONS)]
        O1[mode] = {'79': [len(obsable), len(classes)],
                    '73': [len([c for c in obsable if c in with_required]), len(with_required)],
                    '62': [len([c for c in obsable if c in executable]), len(executable)],
                    'classes': sorted(obsable)}
    O1['direct_only_classes'] = sorted(set(O1['all']['classes']) - set(O1['by_execution']['classes']))
    R['O1'] = O1

    # D1 diagnostic discrimination (secondary): faithful, per operation
    PREFIX = [('RSA-SER-', 'rsa-ser'), ('EC-', 'ec-ser'), ('HKDF-', 'hkdf'), ('GCM-', 'gcm'), ('OAEP-', 'oaep'), ('PSS-', 'pss')]
    op_of = {c: next(op for pre, op in PREFIX if c.startswith(pre)) for c in classes}
    # D8: classes with an identical intervention count as one stimulus. Checked
    # outside this script (validation of the analysis, results report §2): the
    # 19 faithful classes have pairwise distinct mutated fixtures, and the ten
    # SDK-layer classes have ten distinct interventions (harness/mutations/
    # sdk-layer.ts). The executed input recorded in the bundle cannot decide it,
    # because SDK-layer interventions act on the output. Each class is a unit.
    D1 = {}
    for op in sorted({op_of[c] for c in faithful}):
        members = [c for c in faithful if op_of[c] == op]
        units = [[c] for c in sorted(members)]
        out = {'units': len(units)}
        # primary: detection spectrum only (detected / not detected), so that an
        # applicability mask alone never separates two classes (the M5 'safe'
        # reading); secondary: the literal spectrum, with n/a as its own value.
        for name, key in (('detection_only', lambda c: tuple('D' if v == 'D' else '-' for _, v in sorted(spectrum(C, c).items()))),
                          ('with_applicability_mask', lambda c: tuple(sorted(spectrum(C, c).items())))):
            sig = {u[0]: key(u[0]) for u in units}
            rows = []
            for u in units:
                H = [v[0] for v in units if sig[v[0]] == sig[u[0]]]
                rows.append({'unit': u, 'H_size': len(H), 'H': H})
            out[name] = {'identifiable_units': sum(1 for r in rows if r['H_size'] == 1), 'rows': rows}
        D1[op] = out
    R['D1'] = D1

    # Hypotheses
    det_all = set(S1['all']['union']['detected_classes'])
    h1 = [c for c in faithful if any(detected(C.get(c, {}).get(r)) for r in RELATIONS if r != 'R_byte')
          and (C.get(c, {}).get('R_byte') is None or not detected(C[c]['R_byte']))]
    R['H1'] = {'supported': len(h1) > 0, 'witness_classes': h1}
    perA = S3['all']['per_class']
    h2a = [c for c, v in perA.items() if v['typed'] and v['kat'] != 'detects' and v['round_trip'] != 'detects']
    h2b = [c for c, v in perA.items() if not v['typed'] and (v['kat'] == 'detects' or v['round_trip'] == 'detects')]
    R['H2'] = {'a_supported': len(h2a) > 0,
               'a_classes': [{'class': c, 'kat': perA[c]['kat'], 'round_trip': perA[c]['round_trip']} for c in h2a],
               'b_baseline_only_classes': [{'class': c, 'kat': perA[c]['kat'], 'round_trip': perA[c]['round_trip']} for c in h2b],
               'c': 'see D1'}
    H3 = {}
    for mode, ex, rels in (('primary', False, {'R_ser', 'R_val', 'R_err', 'R_cap'}),
                           ('without_R_cap', False, {'R_ser', 'R_val', 'R_err'}),
                           ('by_execution', True, {'R_ser', 'R_val', 'R_err', 'R_cap'})):
        detd = [c for c in faithful if any(detected(C.get(c, {}).get(r), ex) for r in RELATIONS)]
        hit = [c for c in detd if any(detected(C.get(c, {}).get(r), ex) for r in rels)]
        H3[mode] = {'numerator': len(hit), 'denominator': len(detd), 'classes': hit,
                    'share': (len(hit) / len(detd)) if detd else None,
                    'meets_one_third': (len(hit) * 3 >= len(detd)) if detd else None,
                    'meets_25pct': (len(hit) * 4 >= len(detd)) if detd else None,
                    'meets_50pct': (len(hit) * 2 >= len(detd)) if detd else None}
    R['H3'] = H3
    minimal = None
    for k in range(0, len(RELATIONS) + 1):
        for sub in itertools.combinations(RELATIONS, k):
            got = {c for c in faithful if any(detected(C.get(c, {}).get(r)) for r in sub)}
            if got == det_all:
                minimal = (minimal or []) + [list(sub)]
        if minimal:
            break
    R['F1'] = {'minimal_sets': minimal, 'size': len(minimal[0]) if minimal else None,
               'activated': bool(minimal) and len(minimal[0]) <= 2}
    R['F2'] = {'activated': not R['H2']['a_supported'] and len(det_all) > 0}
    return R


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    run = load(argv[1])
    pops = load(os.path.join(HERE, 'populations.json'))
    if run.get('runKind') != 'scored':
        print('warning: not a scored run', file=sys.stderr)
    R = analyse(run, pops)
    os.makedirs(argv[2], exist_ok=True)
    with open(os.path.join(argv[2], 'results.json'), 'w', encoding='utf-8') as f:
        json.dump(R, f, indent=1, sort_keys=False, ensure_ascii=False)
    print(json.dumps({k: R[k] for k in ('H1', 'F1', 'F2')}, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
