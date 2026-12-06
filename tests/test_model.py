"""model/model.py against tests/fixtures.json: the WOTS chain counts, SLH-DSA-128s,
the stateless and stateful parameter sets, the report's variants, and BGS-CC
against the tables of its paper and the files of its search."""
import os
import sys
import tempfile
from fractions import Fraction
from math import floor

from common import M, FIX, GENERATED_REQUIRED, missing, tuple_of


def test_wots_chain_counts():
    """FIPS 205 chain counts, l1 rounded up: 28 chains for w = 32, not 27."""
    for w, l in FIX['wots_len'].items():
        assert M.wots_len(int(w)) == l, (w, M.wots_len(int(w)), l)
    for w, l in FIX['wots_len_wc'].items():
        assert M.wots_len(int(w), wc=True) == l
    for w, s in FIX['swn'].items():
        assert M.SWN[int(w)] == s


def test_wots_padded_digit():
    """Where log2 w does not divide the 8n message bits, the last digit is
    padded with zero bits (base_2b of the SHRINCS specification): the messages
    by digit sum against a digit-by-digit count, the target sums against the
    specification's formula, and the mean WOTS-TW verification, which the
    model of shrincs-bip gives as well."""
    bits = 8 * M.N
    assert {w: M.wots_pad_bits(w) for w in (2, 4, 16, 32, 64, 128, 256, 65536)} == \
        {2: 0, 4: 0, 16: 0, 32: 2, 64: 4, 128: 5, 256: 0, 65536: 0}
    means = {16: '267.1229', 32: '438.8438', 64: '784.5469', 128: '1403.4492', 256: '2415.0293'}
    for w, mean in means.items():
        l1, pad = M.wots_len1(w), M.wots_pad_bits(w)
        l2 = M.wots_len(w) - l1
        counts = [1]                         # messages by the sum of the digits so far
        for _ in range(l1 - 1):              # a uniform digit: a sliding window
            nxt, window = [], 0
            for s in range(len(counts) + w - 1):
                window += counts[s] if s < len(counts) else 0
                window -= counts[s - w] if s >= w else 0
                nxt.append(window)
            counts = nxt
        last = range(0, w, 2**pad)           # the last digit: every 2^pad-th value
        nxt = [0] * (len(counts) + w - 1)
        for s, n in enumerate(counts):
            for v in last:
                nxt[s + v] += n
        counts = nxt
        top = l1 * (w - 1)
        assert sum(counts) == 2**bits and len(counts) == top + 1
        assert all(M.wots_messages_with_sum(w, s) == counts[s] for s in range(top + 1)), w
        assert M.wots_messages_with_sum(w, top + 1) == M.wots_messages_with_sum(w, -1) == 0
        # the all-ones message has the largest sum, alone: its last digit is w - 2^pad
        largest = (l1 - 1) * (w - 1) + w - 2**pad
        assert counts[largest] == 1 and not any(counts[largest + 1:]), w
        swn = M.SWN[w]
        assert swn == -(-largest // 2) and counts[swn] == max(counts), (w, swn)
        assert M.wots_c_attempts(w, swn) == -(-2**bits // counts[swn])
        steps = sum(n * (top - s + l2 * (w - 1) - M._digit_sum(top - s, w))
                    for s, n in enumerate(counts))
        assert '%.4f' % (steps / 2**bits) == mean, (w, steps / 2**bits)
        for count in (1, 7, 1000):
            assert M.wots_tw_mean_steps(w, count) == floor(Fraction(count * steps, 2**bits)
                                                           + Fraction(1, 2)), (w, count)


def test_baseline_metrics():
    b = FIX['baseline']
    m = M.spx_metrics(63, 7, 14, 12, 16)
    for k in ('size', 'kg', 'sg', 'sv', 'sv_worst'):
        assert m[k] == b[k], (k, m[k], b[k])
    assert abs(m['cpb'] - 2193 / 7856) < 1e-12
    assert abs(m['cpb_worst'] - 3893 / 7856) < 1e-12


def test_stateless_fixtures():
    for key, f in FIX['stateless'].items():
        m = M.spx_metrics(*tuple_of(key))
        for k in ('size', 'kg', 'sg', 'sv', 'sv_worst'):
            assert m[k] == f[k], (key, k, m[k], f[k])


def test_stateful_model():
    """UXMSS and XMSS-MT against the fixtures."""
    for key, f in FIX['stateful']['uxmss'].items():
        ots, w = key.split(',')
        m = M.uxmss_metrics(ots, int(w))
        assert m == f, (key, m, f)
    for key, f in FIX['stateful']['xmssmt'].items():
        parts = key.split(',')
        m = M.xmssmt_metrics(parts[0], int(parts[1]), int(parts[2]), int(parts[3]))
        assert m == f, (key, m, f)


def test_variant_fixtures():
    """Frozen values from a real `sage model/costs.sage` run against model/model.py."""
    for key, f in FIX['variants'].items():
        scheme, rest = key.split('|')
        h, d, k, a, w, swn = (int(x) for x in rest.split(','))
        m = M.scheme_metrics(scheme, h, d, k, a, w, swn)
        for fld in ('size', 'kg', 'sg', 'sv', 'sv_worst'):
            assert m[fld] == f[fld], (key, fld, m[fld], f[fld])


def test_bgs_fixtures():
    """BGS-CC under both hypertrees; the first two sets are frozen from a real
    `sage model/bgs_cc.sage` run."""
    for key, f in FIX['bgs'].items():
        scheme, dw, cfg = key.split('|', 2)
        d, w = (int(x) for x in dw.split(','))
        h, *fts = M.bgs_key(cfg)
        m = M.bgs_metrics(scheme, h, d, w, *fts)
        for fld in ('size', 'kg', 'sg', 'sv', 'sv_worst'):
            assert m[fld] == f[fld], (key, fld, m[fld], f[fld])


def test_bgs_paper():
    """The few-time part and its coverage bound against the paper's tables."""
    for key, f in FIX['bgs_paper'].items():
        if key == '_about':
            continue
        m = M.bgs_fts_metrics(*M.bgs_key(key))
        for fld in ('size', 'sg', 'sv'):
            assert m[fld] == f[fld], (f['set'], fld, m[fld], f[fld])
        if 'bits' in f:
            bits = M.bgs_cover_bits(*M.bgs_key(key), f['q_s_log2'])
            assert floor(bits * 1000) / 1000 == f['bits'], (f['set'], bits, f['bits'])


def test_bgs_hypertree_with_fors():
    """What surrounds the few-time signature, with FORS added, is the SPX and
    W+C of the other tests."""
    def fors(k, a):
        return {'size': k * (a + 1) * M.N,
                'sg': k * 2**a * (M.C_PRF + M.C_TH1) + k * (2**a - 1) * M.C_TH2 + M.compute_th(k),
                'sv': k * M.C_TH1 + k * a * M.C_TH2 + M.compute_th(k)}

    cases = [('SPX',) + tuple_of(key) + (0,) for key in FIX['stateless']]
    for key in FIX['variants']:
        scheme, rest = key.split('|')
        if scheme == 'W+C':
            cases.append((scheme,) + tuple_of(rest))
    for scheme, h, d, k, a, w, swn in cases:
        ht, f, m = M.hypertree_metrics(h, d, w, swn), fors(k, a), M.scheme_metrics(scheme, h, d, k, a, w, swn)
        got = (ht['size'] + f['size'], ht['kg'], ht['sg'] + f['sg'], ht['sv'] + f['sv'],
               ht['sv_worst'] + f['sv'])
        want = (m['size'], m['kg'], m['sg'], m['sv'], m['sv_worst'])
        assert got == want, ((scheme, h, d, k, a, w, swn), got, want)


def bgs_set_key(r):
    return tuple(tuple(r[k]) if k == 'c' else r[k] for k in M.BGS_FTS_FIELDS)


def test_bgs_sets():
    """bgs_cc/q<Q>_sets.csv, the sets in git, of every budget: no set twice,
    each at the security target by the search's own cover bits and of a code
    the search lists as done, and the summary beside the file agrees. Where
    the candidates are generated, each of them is one of the sets."""
    grid, target = M.PARAMETERS['stateless']['grid'], M.PARAMETERS['security_bits']
    budgets = M.bgs_budgets()
    assert M.PARAMETERS['bgs_cc']['q_s_log2'] in budgets, budgets
    for q in budgets:
        rows, summary = M.bgs_sets_rows(q), M.bgs_sets_summary(q)
        bits = {bgs_set_key(r): r['bits'] for r in rows}
        assert len(bits) == len(rows) == summary['stored'], (q, len(bits), len(rows))
        assert min(bits.values()) >= target, q
        region = summary['region']
        assert (region['q_s_log2'], region['security_bits'], region['max_size']) == \
            (q, target, grid['max_size']), (q, region)
        assert len(set(summary['codes'])) == len(summary['codes']), q
        codes = {' '.join(map(str, r['c'])) + '|%d' % r['E'] for r in rows}
        assert codes <= set(summary['codes']), (q, sorted(codes - set(summary['codes']))[:3])
        for r in rows:
            assert r['L'] == len(r['c']) - 1 and region['h'][0] <= r['h'] <= region['h'][1], (q, r)
        if os.path.exists(os.path.join(M.ROOT, M.bgs_path(q))):
            for r in M.bgs_fts_rows(q):
                assert bits.get(bgs_set_key(r)) == r['bits'], (q, r)


def bgs_file_rows(q_s_log2):
    """The candidates of a budget's search after the checks every such file
    has to pass: each is at the security target by its own search and comes
    with hypertrees of the grid, and the summary beside the file agrees."""
    rows = M.bgs_fts_rows(q_s_log2)
    grid = M.PARAMETERS['stateless']['grid']
    seen = set()
    for r in rows:
        assert r['bits'] >= M.PARAMETERS['security_bits'], r
        key = bgs_set_key(r)
        assert key not in seen, key
        seen.add(key)
        assert any(r['trees'].values()), r
        for scheme, trees in r['trees'].items():
            assert len(set(trees)) == len(trees), r
            for d, w in trees:
                assert r['h'] % d == 0 and grid['d'][0] <= d <= grid['d'][1], (r, d)
                assert w in M.bgs_w(scheme), (r, scheme, w)
    search = M.bgs_search(q_s_log2)
    assert search['sets'] == len(rows), search['sets']
    assert search['candidates'] == {scheme: sum(len(r['trees'][scheme]) for r in rows)
                                    for scheme in M.BGS_SCHEMES}, search['candidates']
    assert (search['region']['q_s_log2'], search['region']['security_bits'],
            search['region']['max_size']) == (q_s_log2, M.PARAMETERS['security_bits'],
                                              grid['max_size'])
    return rows


def test_bgs_cover_bits():
    """The candidates of the default budget: the file's own checks, and a
    sample of the cover bits re-evaluated here."""
    q_s_log2 = M.PARAMETERS['bgs_cc']['q_s_log2']
    if missing(M.bgs_path(q_s_log2), M.bgs_path(q_s_log2, '.json')):
        return
    rows = bgs_file_rows(q_s_log2)
    assert len(rows) == FIX['bgs_fts_count'], len(rows)
    bits = {tuple(tuple(r[k]) if k == 'c' else r[k] for k in M.BGS_FTS_FIELDS): r['bits']
            for r in rows}
    for key, want in FIX['bgs_cover_bits'].items():
        cfg = M.bgs_key(key)
        assert bits[cfg[:6] + (tuple(cfg[6]),) + cfg[7:]] == want, key
        here = M.bgs_cover_bits(*cfg, q_s_log2)
        assert abs(here - want) < 6e-4, (key, here, want)    # the file rounds to 0.001


def test_bgs_other_budgets():
    """The candidates of the other budgets, where there are any: the file's own
    checks, and three sets of each re-evaluated at its budget."""
    for q in M.bgs_budgets():
        if q == M.PARAMETERS['bgs_cc']['q_s_log2']:
            continue
        if missing(M.bgs_path(q), M.bgs_path(q, '.json')):
            return
        rows = bgs_file_rows(q)
        # near the target and with a small code, which keeps the test quick
        near = [r for r in rows
                if r['bits'] < 129 and M.bgs_code_size(r['c'], r['E']) * 2**len(r['c']) <= 10000]
        assert near, q
        for r in near[::max(1, len(near) // 3)][:3]:
            here = M.bgs_cover_bits(*[r[k] for k in M.BGS_FTS_FIELDS], q)
            assert abs(here - r['bits']) < 6e-4, (q, r, here)


def test_bgs_centered_cover():
    """The shared address count survives bucket thinning in both coordinates."""
    from math import fsum, isclose

    q, h, b = 40, 30, 6
    n = 1 << q
    pa, pb = 2.0**-h, 2.0**-b
    weights, rows, address_tail, bucket_tail = M.centered_loads(q, h, b)
    means = [fsum(k * p for k, p in enumerate(row)) for row in rows]
    joint = fsum(w * mean**2 for w, mean in zip(weights, means))
    # For A ~ Bin(n, pa), the two bucket loads have independent conditional
    # means A*pb, hence E[B1*B2] = E[A^2]*pb^2.
    assert isclose(fsum(w*m for w, m in zip(weights, means)), n*pa*pb, rel_tol=1e-12)
    assert isclose(joint, ((n*pa)**2 + n*pa*(1-pa)) * pb**2, rel_tol=1e-12)
    assert max(address_tail, bucket_tail) <= 2.0**-172
    assert M.centered_loads(h + 5, h, b) is None
    assert M.centered_loads(q - 0.5, h, b) is None
    # Independently enclosed with integer, outward-rounded probabilities.
    bits = M.bgs_cover_bits(h, 2, 4, 11, b, 3, (1, 2, 2, 1, 2), 4, 28672, q)
    assert 128.13008677 < bits < 128.13008679, bits


def check_high_mean_replacements(S, code, caps, q, missing, ints, floats):
    """The saved sets predate centered thinning. A historical high-load K=1
    row can leave the frontier when a newly eligible K>1 row wins under the
    search's actual signing/verification grain and tie-breaks."""
    import numpy as np
    c, E = code
    _, _, _, single_i, single_f, _ = S.code_sets((c, E, None, (caps, 1)))
    singles = {tuple(i): f for i, f in zip(single_i, single_f)}
    for key, bits in missing:
        K, _, _, _, h, _ = key
        assert K == 1 and q - h > 5, (q, code, key)
        old = singles[key]
        assert round(float(old[3]), 3) == bits, (q, code, key, old[3], bits)
        peers = floats[(ints[:, 0] > 1) & (ints[:, 4] == h) & (floats[:, 0] == old[0])]
        assert len(peers) and np.all(peers[:, 3] >= S.LAMBDA + S.MARGIN), (q, code, key)
        costs = np.vstack((peers, old))
        kept = S.staircase(np.full(len(costs), h), costs[:, 0], costs[:, 1], costs[:, 2])
        assert len(peers) not in kept, (q, code, key, 'historical row still on the frontier')


def test_bgs_search():
    """scripts/bgs_cc_search.py against its files. Step 1, at the default budget and the
    two outermost: for the code with the most sets in git among those with a quick table,
    once without chains and once with, it reproduces the saved delta and cover bits.
    A historical high-load K=1 row may be displaced by newly feasible K>1 rows.
    The sets of the default budget are as step 1 leaves
    them: in its order, none dropped for another. Step 2 on them gives the generated
    candidates byte for byte, so those are the candidates of the current costs."""
    try:
        import numpy  # noqa: F401
    except ImportError:
        assert not GENERATED_REQUIRED, 'numpy is missing'
        print('  [skip] numpy is not installed')
        return
    sys.path.insert(0, os.path.join(M.ROOT, 'scripts'))
    import bgs_cc_search as S
    budgets = M.bgs_budgets()
    default = M.PARAMETERS['bgs_cc']['q_s_log2']
    for q in sorted({default, budgets[0], budgets[-1]}):
        region = M.bgs_sets_summary(q)['region']
        by_code = {}
        for r in M.bgs_sets_rows(q):
            by_code.setdefault((tuple(r['c']), r['E']), []).append(r)
        quick = [code for code in by_code if S.table_seconds(*code, 0.05) is not None]
        S.set_budget(q)
        for chains in (False, True):
            c, E = max((code for code in quick if (code[1] > 0) == chains),
                       key=lambda code: (len(by_code[code]), code))
            _, _, _, ints, floats, _ = S.code_sets((c, E, None, (2.0**region['sign_cap'],
                                                                  region['kmax'])))
            found = {tuple(int(x) for x in i): round(float(f[3]), 3)
                     for i, f in zip(ints, floats)}
            displaced = []
            for r in by_code[(c, E)]:
                key = (r['K'], r['r'], r['u'], r['b'], r['h'], r['delta'])
                if key in found:
                    assert found[key] == r['bits'], (q, c, E, key, found[key], r['bits'])
                else:
                    displaced.append((key, r['bits']))
            if displaced:
                check_high_mean_replacements(S, (c, E), 2.0**region['sign_cap'], q,
                                             displaced, ints, floats)
    # This feasible two-coordinate row was excluded by the uncentered address
    # tail. Check the actual retained row and the separate per-set checker.
    import bgs_cc_check as checker
    c, E = (1, 2, 2, 1, 2), 4
    cfg = dict(zip(M.BGS_FTS_FIELDS, (30, 2, 4, 11, 6, 3, c, E, 28672)))
    S.set_budget(40)
    _, _, _, ints, floats, _ = S.code_sets((c, E, None, (2.0**27, 2)))
    matches = (ints == (2, 11, 3, 6, 30, 28672)).all(axis=1)
    assert matches.sum() == 1
    assert 128.13008677 < floats[matches, 3].item() < 128.13008679
    assert 128.13008677 < checker.cover_bits(cfg, checker.Code(c, E), 2**40) < 128.13008679
    S.set_budget(default)
    # reading the sets also compares the costs of the search with those the sets were kept under
    store = S.Store(os.path.join(M.ROOT, M.bgs_sets_path(default)), None)
    keep = S.staircase(store.I[:, 4], store.F[:, 0], store.F[:, 1], store.F[:, 2])
    assert keep.tolist() == list(range(len(store.I))), 'the sets are not as step 1 leaves them'
    if missing(M.bgs_path(default), M.bgs_path(default, '.json')):
        return
    with tempfile.TemporaryDirectory() as tmp:
        S.frontier_only(default, out=os.path.join(tmp, 'fts.csv'), quiet=True)
        for ext in ('.csv', '.json'):
            with open(os.path.join(tmp, 'fts' + ext), 'rb') as now, \
                    open(os.path.join(M.ROOT, M.bgs_path(default, ext)), 'rb') as generated:
                assert now.read() == generated.read(), \
                    M.bgs_path(default, ext) + ' is not what step 2 gives now: generate it again'
