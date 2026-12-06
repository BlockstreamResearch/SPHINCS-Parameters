"""The site's JavaScript under node: each page's numbers against model/model.py
and the fixtures, its copies of parameters.json, its loading of site/data.json,
and constructs the pages must avoid. Skipped without node."""
import json
import os
import re

from common import M, FIX, ROOT, DATA_JSON, BUDGET_JSON, missing, tuple_of, page_js, run_node, site_data


def test_site_explorer():
    js = page_js('stateless.html')
    tuples = [list(tuple_of(k)) for k in FIX['stateless']]
    js += f"""
const _tuples = {json.dumps(tuples)};
const out = {{ metrics: {{}} }};
for (const t of _tuples) {{
  const m = metrics({{h:t[0], d:t[1], k:t[2], a:t[3], w:t[4]}});
  out.metrics[t.join(',')] = [m.size, m.kg, m.sg, m.sv, m.sv_worst];
}}
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    for key, f in FIX['stateless'].items():
        got = out['metrics'][key]
        want = [f['size'], f['kg'], f['sg'], f['sv'], f['sv_worst']]
        assert got == want, (key, got, want)


def test_site_security_small_trees():
    """The custom-candidate panel accepts any (h, k, a), so the forgery sum
    must stay cheap when the hypertree has few leaves (lambda = q_s / 2^h
    huge)."""
    js = page_js('stateless.html')
    js += """
const t0 = Date.now();
const out = {
  // lambda = 2^26 and 2^33: every FORS instance is reused millions of times
  h14: forsForgeryExponent(Q_S_LOG2, 14, 14, 12),
  h7: forsForgeryExponent(Q_S_LOG2, 7, 14, 12),
  // same lambda with 2^40 leaves per tree: (2^26 / 2^40)^14 = 2^-196
  h14_a40: forsForgeryExponent(Q_S_LOG2, 14, 14, 40),
  // lambda = 2^12 and 2^5: every term is summed (stride 1)
  h28: forsForgeryExponent(Q_S_LOG2, 28, 14, 12),
  h35: forsForgeryExponent(Q_S_LOG2, 35, 14, 12),
};
out.ms = Date.now() - t0;
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    assert 0 <= out['h14'] < 1e-3 and 0 <= out['h7'] < 1e-3, out
    assert abs(out['h14_a40'] - 196) < 1e-3, out
    assert abs(out['h28'] - 9.2530) < 1e-3 and abs(out['h35'] - 94.7784) < 1e-3, out
    assert out['ms'] < 5000, out     # about 0.1 s


def test_site_schemes():
    """The custom candidate of stateless.html computes W+C, FORS+C and PORS+FP
    in the browser: the page's model against model/model.py, on the frozen
    sage tuples and off the grid, and against a sample of the pools that sage
    exported."""
    js = page_js('stateless.html')
    cases = []
    for key in FIX['variants']:
        scheme, rest = key.split('|')
        cases.append([scheme] + [int(x) for x in rest.split(',')])
    # Off the grid: the tuple of SLH-DSA-128s, every w with a target sum, tall trees
    for scheme in ('W+C', 'W+C_F+C', 'W+C_P+FP'):
        for h, d, k, a, w in ((63, 7, 14, 12, 16), (30, 3, 9, 15, 32), (36, 4, 13, 11, 64),
                              (28, 2, 21, 9, 128), (66, 11, 6, 24, 256)):
            cases.append([scheme, h, d, k, a, w, M.SWN[w]])
    data_path = None if missing(DATA_JSON) else os.path.join(ROOT, DATA_JSON)
    js += f"""
const out = {{ metrics: [], pools: {{}} }};
for (const [scheme, h, d, k, a, w, swn] of {json.dumps(cases)}) {{
  const m = schemeMetrics(scheme, {{h, d, k, a, w, swn}});
  out.metrics.push([m.mmax, m.size, m.kg, m.sg, m.sv, m.svWorst]);
}}
// without swn, the target sum is the one of w
out.default_swn = schemeMetrics('W+C', {{h: 44, d: 4, k: 8, a: 16, w: 16}}).swn;
// (k - 1) * a - 22 is below the smallest authentication set
try {{
  schemeMetrics('W+C_P+FP', {{h: 40, d: 5, k: 3, a: 4, w: 16}});
  out.out_of_range = false;
}} catch (e) {{ out.out_of_range = e instanceof RangeError; }}
out.security = {{
  fors: schemeForgeryExponent('W+C_F+C', 44, 8, 16),
  pors: schemeForgeryExponent('W+C_P+FP', 44, 8, 16),
  pors_short: schemeForgeryExponent('W+C_P+FP', 36, 9, 14),
}};
const dataPath = {json.dumps(data_path)};
if (dataPath) {{
  const data = JSON.parse(require('fs').readFileSync(dataPath, 'utf8'));
  const KEYS = ['swn', 'mmax', 'size', 'kg', 'sg', 'sv', 'sv_worst'];
  for (const s of data.meta.schemes.filter(s => s !== 'SPX')) {{
    const pool = poolFromData(data, s);
    const step = Math.max(1, Math.floor(pool.length / 25));
    out.pools[s] = true;
    for (let i = 0; i < pool.length; i += step) {{
      const c = pool[i], m = metrics(c, s);
      if (KEYS.some(key => m[key] !== c[key]) || schemeForgeryExponent(s, c.h, c.k, c.a) < 128) out.pools[s] = false;
    }}
  }}
}}
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    for case, got in zip(cases, out['metrics']):
        m = M.scheme_metrics(*case)
        want = [m['mmax'], m['size'], m['kg'], m['sg'], m['sv'], m['sv_worst']]
        assert got == want, (case, got, want)
    assert out['default_swn'] == M.SWN[16], out['default_swn']
    assert out['out_of_range'], 'PORS+FP below the smallest authentication set must be a RangeError'
    # model/security.sage, recomputed in 120-digit decimals
    sec = out['security']
    assert abs(sec['fors'] - 128.2840) < 1e-3, sec
    assert abs(sec['pors'] - 130.8261) < 1e-3 and abs(sec['pors_short'] - 87.7155) < 1e-3, sec
    assert all(out['pools'].values()), out['pools']


def test_site_bgs():
    """The BGS-CC schemes of stateless.html: the page's model against
    model/model.py on every set of the candidates and every hypertree, and the
    pools the page builds from site/data.json, with and without the
    non-standard w."""
    if missing(M.bgs_path()):
        return
    js = page_js('stateless.html')
    heights = {r['h'] for r in M.bgs_fts_rows()}
    hts = {s: M.bgs_hypertrees(s, heights) for s in M.BGS_SCHEMES}
    fts_path = os.path.join(ROOT, M.bgs_path())
    data_path = None if missing(DATA_JSON) else os.path.join(ROOT, DATA_JSON)
    js += f"""
const fs = require('fs');
const out = {{ fts: [], ht: {{}}, pools: {{}} }};
for (const line of fs.readFileSync({json.dumps(fts_path)}, 'utf8').trim().split('\\n').slice(1)) {{
  const [h, K, L, r, b, u, c, E, delta] = line.split(',');
  const m = bgsFtsMetrics({{ h: +h, K: +K, L: +L, r: +r, b: +b, u: +u, c: c.split(' ').map(Number),
                            E: +E, delta: +delta }});
  out.fts.push([m.size, m.sg, m.sv]);
}}
const hts = {json.dumps({s: [t[:3] for t in ts] for s, ts in hts.items()})};
for (const s of Object.keys(hts)) out.ht[s] = hts[s].map(([h, d, w]) => {{
  const m = hypertreeMetrics(h, d, w, BGS_SCHEMES[s]);
  return [m.swn, m.size, m.kg, m.sg, m.sv, m.svWorst];
}});
out.ids = Object.keys(BGS_SCHEMES).map(s => [s, SCHEME_IDS[s], SCHEME_LABELS[s], CUSTOM_SCHEMES.includes(s)]);
const dataPath = {json.dumps(data_path)};
if (dataPath) {{
  const data = JSON.parse(fs.readFileSync(dataPath, 'utf8'));
  out.schemes = siteSchemes(data);
  out.selfcheck = data.bgs_cc ? selfCheckBgs(data.bgs_cc) : null;
  const KEYS = ['size', 'kg', 'sg', 'sv', 'sv_worst', 'swn'];
  for (const s of (data.bgs_cc ? data.bgs_cc.schemes : [])) {{
    const pool = bgsPoolFromData(data, s);
    let ok = pool.every(c => c.size < data.meta.grid.max_size && c.h % c.d === 0 && c.bgs.bits >= 128);
    for (let i = 0; i < pool.length; i += Math.max(1, Math.floor(pool.length / 40))) {{
      const c = pool[i], m = metrics(c, s);
      if (KEYS.some(key => m[key] !== c[key])) ok = false;
    }}
    state.pools[s] = pool;
    state.scheme = s;
    const shown = [false, true].map(on => {{ state.showOptW = on; rebuildInitialPool(); return state.initialPool.length; }});
    out.pools[s] = [pool.length, ok, tupleText(pool[0]), bgsText(pool[0].bgs), shown];
  }}
}}
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    rows = M.bgs_fts_rows()
    assert len(out['fts']) == len(rows) == FIX['bgs_fts_count']
    for r, got in zip(rows, out['fts']):
        m = M.bgs_fts_metrics(*[r[k] for k in M.BGS_FTS_FIELDS])
        assert got == [m['size'], m['sg'], m['sv']], (r, got, m)
    for scheme, ts in hts.items():
        for t, got in zip(ts, out['ht'][scheme]):
            m = M.hypertree_metrics(*t)
            want = [t[3], m['size'], m['kg'], m['sg'], m['sv'], m['sv_worst']]
            assert got == want, (scheme, t, got, want)
    # each scheme has a button, a share-link id and a place in the custom panel
    assert [x[0] for x in out['ids']] == list(M.BGS_SCHEMES), out['ids']
    assert all(sid and label and custom for _, sid, label, custom in out['ids']), out['ids']
    if 'schemes' in out and out['selfcheck'] is not None:
        assert out['selfcheck'] == 0, out['selfcheck']
        assert out['schemes'][-len(out['pools']):] == list(out['pools']), out['schemes']
        optional = set(M.PARAMETERS['stateless']['w_optional'])
        for scheme, (count, ok, tuple_text, bgs_text, shown) in out['pools'].items():
            assert ok and count == FIX['bgs_pool_counts'][scheme], (scheme, count, ok)
            assert tuple_text.startswith('(h, d, w) = (') and bgs_text.startswith('K = '), tuple_text
            standard = sum(1 for r in rows for _, w in r['trees'][scheme] if w not in optional)
            assert shown == [standard, count] and 0 < standard < count, (scheme, shown, standard)


def test_site_bgs_candidate():
    """A BGS-CC candidate of your own on stateless.html: the page's coverage
    bound against model/model.py and the cover bits of the search, the local
    table entry by entry, the bound on the counter search, the costs, and
    what the form accepts."""
    js = page_js('stateless.html')
    paper = [1, 5, 10, 0, 3, [3, 3, 3, 3, 3, 6], 8, 311296]       # the paper's 128s, the form's default
    codes = [[3, 3, 3, 3, 3, 6], 8], [[0, 0], 0], [[0, 0, 0, 0, 0], 0], [[2, 0], 1], [[1, 1, 2], 2], [[0, 5], 5]
    q40 = M.PARAMETERS['bgs_cc']['q_s_log2']
    searched = [(list(M.bgs_key(key)), q40) for key in FIX['bgs_cover_bits']]
    # off the searches: other budgets, few leaves, buckets, several coordinates, no chains
    others = [([63] + paper, 64), ([63] + paper, 20), ([40] + paper, 40), ([10] + paper, 40),
              ([30, 2, 4, 11, 6, 3, [1, 2, 2, 1, 2], 4, 28672], 40),  # 1024 visits per address
              ([40, 3, 2, 12, 5, 0, [1, 1, 2], 2, 4096], 40), ([44, 8, 1, 30, 2, 2, [0, 1], 1, 1], 44),
              ([40, 1, 1, 2, 0, 0, [0, 0], 0, 2**32], 40), ([60, 2, 4, 20, 0, 6, [0, 0, 0, 0, 0], 0, 2**31], 60),
              ([36, 64, 5, 256, 3, 3, [3, 3, 3, 3, 3, 6], 8, 77], 36)]
    forms = [   # scheme, (h, d, w), changes to the paper's set -> valid, errors, notes
        ('BGS', (63, 7, 16), {}, [True, 0, 0]),
        ('BGS', (63, 7, 4), {}, [True, 0, 0]),
        ('BGS', (63, 7, 32), {}, [True, 0, 1]),                       # exploratory w
        ('W+C_BGS', (63, 7, 16), {}, [True, 0, 0]),
        ('W+C_BGS', (63, 7, 4), {}, [False, 1, 0]),                   # no WOTS+C target sum
        ('BGS', (63, 8, 16), {}, [False, 1, 0]),                      # d does not divide h
        ('BGS', (63, 7, 16), {'E': 22}, [False, 1, 0]),               # above the sum of c
        ('BGS', (63, 7, 16), {'E': 21}, [True, 0, 0]),
        ('BGS', (63, 7, 16), {'c': [3], 'L': 0}, [False, 1, 0]),
        ('BGS', (63, 7, 16), {'c': [3, None], 'L': 1}, [False, 1, 0]),
        ('BGS', (63, 7, 16), {'r': 1}, [False, 1, 0]),
        ('BGS', (63, 7, 16), {'delta': 0}, [False, 1, 0]),
        ('BGS', (63, 7, 16), {'delta': 2**32}, [True, 0, 0]),
        ('BGS', (63, 7, 16), {'delta': 2**32 + 1}, [False, 1, 0]),
        ('BGS', (63, 7, 16), {'K': 65}, [False, 1, 0]),               # beyond what the page computes
        ('BGS', (63, 7, 16), {'K': 0, 'b': -1}, [False, 2, 0]),
        ('BGS', (63, 7, 16), {'delta': 1}, [True, 0, 1]),             # the counter search runs out
    ]
    js += f"""
const out = {{ tables: [], bits: [], counter: [], forms: [] }};
for (const [c, E] of {json.dumps(codes)}) out.tables.push(bgsLocalTable(c, E));
const tables = new Map();
for (const [[h, K, L, r, b, u, c, E, delta], q] of {json.dumps(searched + others)}) {{
  const g = {{ h, K, L, r, b, u, c, E, delta }};
  const code = c.join(',') + '|' + E;
  if (!tables.has(code)) tables.set(code, bgsLocalTable(c, E));
  out.bits.push(bgsCoverBits(g, q, tables.get(code)));
  out.counter.push(bgsCounterBits(g, q));
}}
const [K, L, r, b, u, c, E, delta] = {json.dumps(paper)};
const paper = {{ K, L, r, b, u, c, E, delta }};
for (const [scheme, [h, d, w], changes] of {json.dumps([f[:3] for f in forms])}) {{
  const bgs = {{ ...paper, ...changes }};
  bgs.c = bgs.c.map(x => x === null ? NaN : x);
  const v = validateCustom({{ h, d, w, bgs }}, scheme);
  out.forms.push([v.valid, v.errors.length, v.warnings.length]);
}}
out.metrics = Object.keys(BGS_SCHEMES).map(s => {{
  const m = metrics({{ h: 63, d: 7, w: 16, bgs: paper }}, s);
  return [m.size, m.kg, m.sg, m.sv, m.sv_worst];
}});
try {{ bgsLocalTable([5, 5, 5, 5, 5, 5, 5, 5, 5, 5], 20); out.limit = false; }}
catch (err) {{ out.limit = err instanceof RangeError; }}
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    for (c, E), got in zip(codes, out['tables']):
        assert got == M._bgs_local(c, E, 24), (c, E)
    for (key, want), got in zip(FIX['bgs_cover_bits'].items(), out['bits']):
        assert abs(got - want) < 6e-4, (key, got, want)              # the search rounds to 0.001
    for (cfg, q), got, counter in zip(searched + others, out['bits'], out['counter']):
        K, r, c, E, delta = cfg[1], cfg[3], cfg[6], cfg[7], cfg[8]
        want = M.bgs_counter_bits(K, r, c, E, delta, q)
        assert abs(counter - want) <= 1e-9 * max(1, abs(want)), (cfg, q, counter, want)
        if (cfg, q) in others:
            want = M.bgs_cover_bits(*cfg, q)
            assert abs(got - want) < 1e-9, (cfg, q, got, want)
    assert abs(out['bits'][len(searched)] - 128.033) < 1e-3, out['bits'][len(searched)]   # the paper's Table 6
    for (scheme, tree, changes, want), got in zip(forms, out['forms']):
        assert got == want, (scheme, tree, changes, got, want)
    for scheme, got in zip(M.BGS_SCHEMES, out['metrics']):
        m = M.bgs_metrics(scheme, 63, 7, 16, *paper)
        assert got == [m['size'], m['kg'], m['sg'], m['sv'], m['sv_worst']], (scheme, got, m)
    assert out['metrics'][0][0] == 5956, out['metrics']               # the paper's Table 6
    assert out['limit'], 'a code beyond the limit must be refused'


def test_site_parameters():
    """The JavaScript model's copies of parameters.json, kept so the pages also
    work without data.json."""
    js = page_js('stateless.html') + """
console.log(JSON.stringify({ w: ALLOWED_W, w_optional: OPTIONAL_W, swn: WOTS_C_SWN,
  uxmss_ref_size: UXMSS_TARGET_SIZE, hsf_max: HSF_MAX, slh: SLH, q_s_log2: Q_S_LOG2 }));
"""
    out = run_node(js)
    if out is None:
        return
    P = M.PARAMETERS
    assert out['w'] == P['stateless']['grid']['w'], out['w']
    assert out['w_optional'] == P['stateless']['w_optional'], out['w_optional']
    assert out['swn'] == P['swn'], out['swn']
    assert out['uxmss_ref_size'] == P['stateful']['uxmss_ref_size']
    assert out['hsf_max'] == P['stateful']['hsf_max']
    assert out['slh'] == {x: P['baseline'][x] for x in ('h', 'd', 'k', 'a', 'w')}, out['slh']
    assert out['q_s_log2'] == P['stateless']['grid']['q_s_log2']


def test_site_main():
    """index.html (SHRINCS main): pinned cards must match model/model.py."""
    js = page_js('index.html')
    js += """
const out = {};
out.pinned = (m => [m.size, m.kg, m.sg, m.sv, m.svWorst])(slhMetrics(PINNED));
out.shrincs_size = shrincsStatelessSize(PINNED);
out.slh = (m => [m.size, m.kg, m.sg, m.sv, m.svWorst])(slhMetrics(SLH));
const swn = WOTS_C_SWN[256];
out.xmss = {};
for (const h of [10, 20, 25, 40]) {
  out.xmss[h] = [xmssMtSize(h,1,256,'WC'), xmssMtKeygenC(h,1,256,'WC'),
    xmssMtSignBdsC(h,1,256,swn,'WC'), xmssMtSignColdC(h,1,256,swn,'WC'),
    xmssMtStateBytes(h,1,256,'WC'), xmssMtVerifyC(h,1,256,swn,'WC')];
}
const hsf = findMaxHsf(256, 'WC', UXMSS_TARGET_SIZE);
out.uxmss = [hsf, uxmssSize(1,hsf,256,'WC'), uxmssSize(hsf,hsf,256,'WC'),
  uxmssKeygenC(hsf,256,'WC'), uxmssSignC(1,hsf,256,swn,'WC'),
  uxmssVerifyC(hsf,hsf,256,swn,'WC')];
// the pinned UXMSS card (first..last signature) and its cold signer
const pw = XMSS_W, pswn = WOTS_C_SWN[pw], phsf = findMaxHsf(pw, 'WC', UXMSS_TARGET_SIZE);
out.pinned_uxmss = {
  w: pw, hsf: phsf,
  size: [uxmssSize(1,phsf,pw,'WC'), uxmssSize(phsf,phsf,pw,'WC')],
  sign: [uxmssSignC(1,phsf,pw,pswn,'WC'), uxmssSignC(phsf+1,phsf,pw,pswn,'WC')],
  cold: uxmssSignColdC(phsf,pw,pswn,'WC'),
  verify: [uxmssVerifyC(1,phsf,pw,pswn,'WC'), uxmssVerifyC(phsf,phsf,pw,pswn,'WC')],
};
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    pm = M.spx_metrics(45, 5, 10, 13, 16)
    assert out['pinned'] == [pm['size'], pm['kg'], pm['sg'], pm['sv'], pm['sv_worst']], out['pinned']
    assert out['pinned'][0] == 5776   # the SLH-DSA signature
    # the page advertises the SHRINCS signature: indicator byte + SLH-DSA signature
    assert out['shrincs_size'] == pm['size'] + M.IND_SIZE == 5777, out['shrincs_size']
    bm = M.spx_metrics(63, 7, 14, 12, 16)
    assert out['slh'] == [bm['size'], bm['kg'], bm['sg'], bm['sv'], bm['sv_worst']], out['slh']
    for h, got in out['xmss'].items():
        m = M.xmssmt_metrics('WC', int(h), 1, 256)
        want = [m['size'], m['kg'], m['sg'], m['sg_cold'], m['state'], m['sv']]
        assert got == want, (h, got, want)
    u = M.uxmss_metrics('WC', 256)
    want = [u['hsf'], u['sz_q1'], u['sz_max'], u['kg'], u['sg'], u['sv_max']]
    assert out['uxmss'] == want, (out['uxmss'], want)
    p = out['pinned_uxmss']
    pw, phsf = p['w'], p['hsf']
    pu = M.uxmss_metrics('WC', pw)
    assert phsf == pu['hsf']
    assert p['size'] == [pu['sz_q1'], pu['sz_max']], p['size']
    assert p['sign'] == [M.uxmss_sign_c(1, phsf, pw, 'WC'),
                         M.uxmss_sign_c(phsf + 1, phsf, pw, 'WC')], p['sign']
    assert p['sign'][0] == pu['sg'] and p['sign'][0] - p['sign'][1] == phsf - 1
    assert p['cold'] == pu['sg_cold'], p['cold']
    assert p['verify'] == [M.uxmss_verify_c(1, phsf, pw, 'WC'), pu['sv_max']], p['verify']


def test_site_stateful():
    js = page_js('stateful.html')
    js += """
const out = { slh: null, uxmss: {}, xmssmt: {} };
const s = buildSLH().metrics;
out.slh = [s.size, s.keygen, s.siggen, s.sigver, s.sigverWorst];
for (const ots of ['TW','WC']) for (const w of [16,32,64,128,256,65536]) {
  const c = buildUxmss(ots, w), m = c.metrics;
  out.uxmss[`${ots},${w}`] = [c.hsf, m.sizeQ1, m.size, m.keygen, m.siggen, m.sigver, m.sigverWorst];
}
""" + "".join(
        f"""{{ const m = buildXmssMt('{k.split(',')[0]}', {k.split(',')[1]}, {k.split(',')[2]}, {k.split(',')[3]}).metrics;
out.xmssmt['{k}'] = [m.size, m.keygen, m.siggen, m.sigver, m.sigverWorst]; }}
""" for k in FIX['stateful']['xmssmt']) + """
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    b = FIX['baseline']
    assert out['slh'] == [b['size'], b['kg'], b['sg'], b['sv'], b['sv_worst']], out['slh']
    for key, f in FIX['stateful']['uxmss'].items():
        want = [f['hsf'], f['sz_q1'], f['sz_max'], f['kg'], f['sg'],
                f['sv_max'], f['sv_max_worst']]
        assert out['uxmss'][key] == want, (key, out['uxmss'][key], want)
    for key, f in FIX['stateful']['xmssmt'].items():
        want = [f['size'], f['kg'], f['sg'], f['sv'], f['sv_worst']]
        assert out['xmssmt'][key] == want, (key, out['xmssmt'][key], want)


def test_site_budgets():
    """The budget slider of stateless.html: its stops, the pools the page
    builds from the file of each budget, and that every candidate of a pool
    reaches the security target at that budget by the page's own analysis."""
    if missing(DATA_JSON):
        return
    d = site_data()
    default = d['meta']['grid']['q_s_log2']
    files = {q: os.path.join(ROOT, BUDGET_JSON % q) for q in d['meta']['budgets'] if q != default}
    if missing(*[BUDGET_JSON % q for q in files]):
        return
    js = page_js('stateless.html') + f"""
const fs = require('fs');
const data = JSON.parse(fs.readFileSync({json.dumps(os.path.join(ROOT, DATA_JSON))}, 'utf8'));
const files = {json.dumps(files)};
const out = {{ stops: budgetsOf(data), budgets: {{}} }};
state.siteData = data;
state.budgetData[data.meta.grid.q_s_log2] = data;
for (const q of out.stops) {{
  if (q in files) state.budgetData[q] = JSON.parse(fs.readFileSync(files[q], 'utf8'));
  state.budget = q;
  buildPools(activeData());
  const res = {{ counts: {{}}, weakest: {{}}, h: [Infinity, 0] }};
  for (const s of Object.keys(state.pools)) {{
    res.counts[s] = state.pools[s].length;
    if (s in BGS_SCHEMES) continue;
    const seen = new Set();
    res.weakest[s] = Infinity;
    for (const c of state.pools[s]) {{
      res.h = [Math.min(res.h[0], c.h), Math.max(res.h[1], c.h)];
      const key = [c.h, c.k, c.a].join();
      if (seen.has(key)) continue;
      seen.add(key);
      res.weakest[s] = Math.min(res.weakest[s], schemeForgeryExponent(s, c.h, c.k, c.a, q));
    }}
  }}
  res.ok = selfCheckData(activeData(), state.pools['SPX']);
  out.budgets[q] = res;
}}
console.log(JSON.stringify(out));
"""
    out = run_node(js)
    if out is None:
        return
    assert out['stops'] == M.PARAMETERS['stateless']['budgets'], out['stops']
    target = M.PARAMETERS['security_bits']
    for q in out['stops']:
        res, grid = out['budgets'][str(q)], M.stateless_grid(q)
        assert res['ok'], q
        assert grid['h'][0] <= res['h'][0] <= res['h'][1] <= grid['h'][1], (q, res['h'])
        want = dict(FIX['variant_pool_counts'], SPX=FIX['site_pool_count'], **FIX['bgs_pool_counts']) \
            if q == default else FIX['budget_pool_counts'][str(q)]
        for scheme, count in res['counts'].items():
            assert count == want[scheme], (q, scheme, count)
        for scheme, bits in res['weakest'].items():
            assert bits >= target, (q, scheme, bits)


def test_site_data_integration():
    """Run both pages' data-loading paths under node against site/data.json."""
    if missing(DATA_JSON):
        return
    data_path = os.path.join(ROOT, 'site', 'data.json')
    # stateless.html: poolFromData must reproduce the pool; STD_M must equal baseline
    js = page_js('stateless.html')
    js += f"""
const data = JSON.parse(require('fs').readFileSync({json.dumps(data_path)}, 'utf8'));
const pool = poolFromData(data, 'SPX');
let ok = pool.length === data.pools.SPX.count;
// the page's optional w set must be the one the dataset was exported with
ok = ok && JSON.stringify(OPTIONAL_W) === JSON.stringify(data.meta.w_optional);
const KEYS = ['size','kg','sg','sv','sv_worst'];
ok = ok && !KEYS.some(k => STD_M[k] !== data.baseline[k]);
const step = Math.max(1, Math.floor(pool.length / 50));
for (let i = 0; i < pool.length; i += step) {{
  const m = metrics(pool[i]);
  if (KEYS.some(k => m[k] !== pool[i][k])) ok = false;
}}
// variant pools must map cleanly too (field mapping + count only; metrics are sage-side)
for (const s of data.meta.schemes) {{
  const vp = poolFromData(data, s);
  if (vp.length !== data.pools[s].count) ok = false;
  if (vp.length && !(vp[0].size > 0 && vp[0].sv_worst >= vp[0].sv)) ok = false;
}}
console.log(JSON.stringify({{ok, n: pool.length}}));
"""
    out = run_node(js)
    if out is not None:
        assert out['ok'] and out['n'] == FIX['site_pool_count'], out
    # stateful.html: the page's own self-check must pass on the shipped data
    js2 = page_js('stateful.html')
    js2 += f"""
SITE_DATA = JSON.parse(require('fs').readFileSync({json.dumps(data_path)}, 'utf8'));
const okCheck = selfCheckStateful(SITE_DATA);
const slh = buildSLH().metrics;
const okSlh = slh.size === SITE_DATA.stateful.slh.size && slh.qsLog2 === 64;
console.log(JSON.stringify({{ok: okCheck && okSlh}}));
"""
    out2 = run_node(js2)
    if out2 is not None:
        assert out2['ok'], out2


def _js_code_chars(src):
    NORMAL, SQ, DQ, TPL, LINE_C, BLOCK_C = range(6)
    state, tpl_depth, line = NORMAL, [], 1
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ''
        if c == '\n':
            line += 1
            if state == LINE_C:
                state = NORMAL
            i += 1
            continue
        if state == NORMAL:
            if c == "'":
                state = SQ
            elif c == '"':
                state = DQ
            elif c == '`':
                state = TPL
            elif c == '/' and nxt == '/':
                state = LINE_C; i += 1
            elif c == '/' and nxt == '*':
                state = BLOCK_C; i += 1
            elif c == '}' and tpl_depth and tpl_depth[-1] == 0:
                tpl_depth.pop(); state = TPL
            else:
                if c == '{' and tpl_depth:
                    tpl_depth[-1] += 1
                elif c == '}' and tpl_depth:
                    tpl_depth[-1] -= 1
                yield line, c
        elif state in (SQ, DQ):
            if c == '\\':
                i += 1
            elif c == ("'" if state == SQ else '"'):
                state = NORMAL
        elif state == TPL:
            if c == '\\':
                i += 1
            elif c == '`':
                state = NORMAL
            elif c == '$' and nxt == '{':
                tpl_depth.append(0); state = NORMAL; i += 1
        elif state == BLOCK_C:
            if c == '*' and nxt == '/':
                state = NORMAL; i += 1
        i += 1


def test_site_js_hazards():
    import glob
    offenders = []

    def scan(name, js, base_line):
        for lineno, ch in _js_code_chars(js):
            if not ch.isascii():
                offenders.append(
                    f'{name}:{base_line + lineno - 1} non-ASCII code char {ch!r} (U+{ord(ch):04X})')

    for path in sorted(glob.glob(os.path.join(ROOT, 'site', '*.html'))):
        html = open(path, encoding='utf-8').read()
        for m in re.finditer(r'<script>(.*?)</script>', html, re.S):
            scan(os.path.basename(path), m.group(1), html[:m.start(1)].count('\n') + 1)
    for path in sorted(glob.glob(os.path.join(ROOT, 'site', '*.js')) +
                       glob.glob(os.path.join(ROOT, 'site', 'js', '*.js'))):
        scan(os.path.relpath(path, os.path.join(ROOT, 'site')), open(path, encoding='utf-8').read(), 1)
    assert not offenders, f'site-JS hazards: {offenders}'
