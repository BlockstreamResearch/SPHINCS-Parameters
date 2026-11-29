#!/usr/bin/env python3
"""Compare tests/fixtures.json with the values the code produces now.

Model values come from model/model.py. Row and pool counts come from the
generated files (analysis/*.csv and site/data.json) and are skipped without them.

    python3 tests/regen_fixtures.py           # list the values that differ
    python3 tests/regen_fixtures.py --write   # write them into tests/fixtures.json
"""
import copy
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, 'fixtures.json')
sys.path.insert(0, os.path.join(ROOT, 'model'))

import model as M  # noqa: E402

METRICS = ('size', 'kg', 'sg', 'sv', 'sv_worst')
BASELINE = tuple(M.PARAMETERS['baseline'][x] for x in ('h', 'd', 'k', 'a', 'w'))
MISSING = '(missing)'


def ints(text):
    return [int(x) for x in text.split(',')]


def update(entry, values, keys):
    for k in keys:
        entry[k] = values[k]


def replace(entry, values):
    """Make entry equal to values while keeping its key order."""
    for k in [k for k in entry if k not in values]:
        del entry[k]
    entry.update(values)


def model_values(fx):
    fx['wots_len'] = {w: M.wots_len(int(w)) for w in fx['wots_len']}
    fx['wots_len_wc'] = {w: M.wots_len(int(w), wc=True) for w in fx['wots_len_wc']}
    fx['swn'] = {w: M.SWN[int(w)] for w in fx['swn']}
    update(fx['baseline'], M.spx_metrics(*BASELINE), METRICS)
    for key, entry in fx['stateless'].items():
        update(entry, M.spx_metrics(*ints(key)), METRICS)
    for key, entry in fx['stateful']['uxmss'].items():
        ots, w = key.split(',')
        replace(entry, M.uxmss_metrics(ots, int(w)))
    for key, entry in fx['stateful']['xmssmt'].items():
        ots, params = key.split(',', 1)
        replace(entry, M.xmssmt_metrics(ots, *ints(params)))
    for key, entry in fx['variants'].items():
        scheme, params = key.split('|')
        update(entry, M.scheme_metrics(scheme, *ints(params)), METRICS)
    for key, entry in fx['bgs'].items():       # bgs_paper holds the paper's values, not ours
        scheme, dw, cfg = key.split('|', 2)
        h, *fts = M.bgs_key(cfg)
        update(entry, M.bgs_metrics(scheme, h, *ints(dw), *fts), METRICS)
    rows = M.bgs_fts_rows()
    fx['bgs_fts_count'] = len(rows)
    # test_bgs_cover_bits evaluates these again: six of the configurations near
    # the target whose code is small, which keeps the test quick
    near = [r for r in rows
            if r['bits'] < 129 and M.bgs_code_size(r['c'], r['E']) * 2**len(r['c']) <= 10000]
    fx['bgs_cover_bits'] = {
        '%d|%d,%d,%d,%d,%d|%s|%d,%d' % (r['h'], r['K'], r['L'], r['r'], r['b'], r['u'],
                                        ','.join(map(str, r['c'])), r['E'], r['delta']): r['bits']
        for r in near[::max(1, len(near) // 6)][:6]}


def pipeline_counts(fx):
    """Read the row and pool counts from the generated files. False if they are missing."""
    csvs = {name: os.path.join(ROOT, 'analysis', name) for name in fx['csv_rows']}
    data_json = os.path.join(ROOT, 'site', 'data.json')
    if not all(os.path.exists(p) for p in [*csvs.values(), data_json]):
        return False
    for name, path in csvs.items():
        with open(path, newline='') as fh:
            fx['csv_rows'][name] = sum(1 for _ in csv.DictReader(fh))
    with open(data_json) as fh:
        data = json.load(fh)
    spx = data['pools']['SPX']
    w = spx['fields'].index('w')
    fx['site_pool_count'] = len(spx['rows'])
    for scheme in fx['variant_pool_counts']:
        if scheme in data['pools']:  # tests/synth_generated.py does not export W+C_P+FP
            fx['variant_pool_counts'][scheme] = data['pools'][scheme]['count']
    fx['optional_pool_counts'] = {str(x): sum(1 for r in spx['rows'] if r[w] == x)
                                  for x in data['meta']['w_optional']}
    for scheme, table in data.get('bgs_cc', {}).get('hypertrees', {}).items():
        fx['bgs_pool_counts'][scheme] = table['count']
    counts = fx.setdefault('budget_pool_counts', {})
    for gone in [q for q in counts if int(q) not in data['meta']['budgets']]:
        del counts[gone]
    for q in data['meta']['budgets']:
        path = os.path.join(ROOT, 'site', 'data-q%d.json' % q)
        if q == data['meta']['grid']['q_s_log2'] or not os.path.exists(path):
            continue
        with open(path) as fh:
            other = json.load(fh)
        # the pools the file has (tests/synth_generated.py does not export W+C_P+FP), and
        # BGS-CC where the budget has a search
        tables = dict(other['pools'], **other.get('bgs_cc', {}).get('hypertrees', {}))
        for scheme, table in tables.items():
            counts.setdefault(str(q), {})[scheme] = table['count']
    return True


def differences(old, new, path=''):
    if isinstance(old, dict) and isinstance(new, dict):
        for k in list(old) + [k for k in new if k not in old]:
            yield from differences(old.get(k, MISSING), new.get(k, MISSING),
                                   f'{path}/{k}' if path else k)
    elif old != new:
        yield path, old, new


def main():
    with open(FIXTURES) as fh:
        old = json.load(fh)
    new = copy.deepcopy(old)
    model_values(new)
    counted = pipeline_counts(new)

    diff = list(differences(old, new))
    for path, a, b in diff:
        print(f'{path}: {a} -> {b}')
    if not counted:
        print('Row and pool counts not checked: run `make check-local` or `make generate` first.')
    if not diff:
        print('tests/fixtures.json matches the code.')
    elif '--write' in sys.argv[1:]:
        with open(FIXTURES, 'w') as fh:
            fh.write(json.dumps(new, indent=1) + '\n')
        print(f'{len(diff)} values updated in tests/fixtures.json.')
    else:
        print(f'{len(diff)} values differ. If the change is intended: make fixtures WRITE=1')


if __name__ == '__main__':
    main()
