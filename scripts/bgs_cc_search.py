#!/usr/bin/env python3
"""Searches the BGS-CC parameter sets of a signature budget for the explorer.

    python3 scripts/bgs_cc_search.py [--budget Q] [--jobs N]
    python3 scripts/bgs_cc_search.py --frontier-only [--budget Q | --budget all]

The search has two steps and two pairs of files. Step 1 depends on BGS-CC alone and writes
bgs_cc/q<Q>_sets.csv, the parameter sets it keeps, and q<Q>_sets.json, what was searched;
both are in git. Step 2 depends on the hypertrees of the explorer and writes
build/bgs_cc/q<Q>_fts.csv, the sets with the hypertrees under which they are candidates, and
q<Q>_fts.json; these are generated, by make data, and not in git. Q is the log2 of the
signatures; the default is the budget of parameters.json. The script needs numpy and nothing
outside this repository: the sizes and costs are those of model/model.py, and the coverage
bound of the paper (Ren and Yu, ePrint 2026/2502, eqs. (21) to (31)) is evaluated here in
floats, on the exact local table of model/model.py. docs/bgs_cc.md says what the files rest
on.

The region: codes c = (first, middle x (L - 1), last) with capacities 0 to 4 and L up to 8,
then the neighbours of the candidates' codes, one step in one capacity away; K up to 8, r up
to 64, u up to 12, b up to 16; h from 20 to 72 at 2^40, moved along with the budget and never
above 72. delta is the largest threshold, of at most three set bits, that keeps the bound at
or below 2^-128.002 and the failure of the counter search, over all signatures, at or below
2^-64.

1. Per code, every (K, r, u, b, h) with such a delta, below the size bound under the smallest
   hypertree and within the signing cap. Of the sets with the same height and size, those that
   another matches or beats in both signing and verification are dropped: under any hypertree
   that other candidate is at least as good in every metric of the explorer. Signing and
   verification count as equal within 1%.
2. Over all codes, the candidates the explorer could show: each set under each hypertree of
   its height (model/model.py, bgs_hypertrees). Within a scheme and a w, a candidate stays if
   no other beats it in size, KeyGen, SigGen and rho, with the average or the worst-case
   verification; SigGen and rho count as equal within --grain. A smaller size with a smaller
   rho is also a smaller SigVer, so SigVer needs no pass of its own.

q<Q>_sets.json lists the codes already done, so a run that stops can be started again, and a
run on finished sets goes one round of neighbours further. --frontier-only repeats step 2
from the sets, in seconds: that is all a change of the hypertree costs needs. The local
tables of the codes are cached in bgs_cc/tables.sqlite (not in git); they do not depend on the
budget. A budget took 10 to 30 minutes on a laptop once the tables were there, and the tables
of the first 14,000 codes about four hours.
"""
import argparse
import csv
import itertools
import json
import math
import multiprocessing
import os
import sqlite3
import sys
import time
from functools import lru_cache

for _name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS', 'VECLIB_MAXIMUM_THREADS'):
    os.environ.setdefault(_name, '1')    # one thread per worker: the workers are the parallelism

import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'model'))
import model as M  # noqa: E402

OUT = os.path.join(ROOT, os.path.dirname(M.bgs_sets_path()))    # bgs_cc/
Q_S_LOG2 = M.PARAMETERS['bgs_cc']['q_s_log2']    # --budget replaces it, in the workers too
LAMBDA = M.PARAMETERS['security_bits']
MAX_SIZE = M.PARAMETERS['stateless']['grid']['max_size']
# R, the authentication path and two layers of 16 chains: the smallest hypertree of the grid
MIN_HYPERTREE = lambda h: M.N * (1 + h + 2 * 16)   # noqa: E731

# The region and the tolerances
R_MAX, U_MAX, B_MAX = 64, 12, 16
H_REGION, REGION_Q, H_MAX = (20, 72), 40, 72    # the heights at 2^40; none above 72 at any budget
Q_MAX = 160     # maximum bucket load tabulated; also the address cutoff on the fallback path
M_CUT = 24      # the local table is exact up to this many signatures at a tree, and 1 above
MARGIN = 0.002  # cover bits asked for above the target, so that a rigorous evaluation agrees
EXHAUSTION_BITS = 64    # the counter search fails over all signatures with at most 2^-this, eq. (20)
GRAIN = 0.01    # step 1: signing and verification closer than this count as equal
PAIR_SECONDS = 2.2e-6   # time of a local table per (codeword, subset) pair, to leave out slow codes


def set_budget(q_s_log2):
    global Q_S_LOG2
    Q_S_LOG2 = q_s_log2


def heights_searched(q_s_log2=None):
    """The hypertree heights of the region, moved along with the budget."""
    shift = (Q_S_LOG2 if q_s_log2 is None else q_s_log2) - REGION_Q
    return np.arange(max(1, H_REGION[0] + shift), min(H_MAX, H_REGION[1] + shift) + 1)


# The codes

def code_family(lmax, cmax):
    """The codes (c, E) with c = (first, middle x (L - 1), last)."""
    for L in range(1, lmax + 1):
        for first, middle, last in itertools.product(range(cmax + 1), repeat=3):
            if L > 1 or middle == 0:
                c = (first,) + (middle,) * (L - 1) + (last,)
                for E in range(sum(c) + 1):
                    yield c, E


def code_neighbours(c, E):
    """The codes one step in one capacity away."""
    for j in range(len(c)):
        for step in (-1, 1):
            if 0 <= c[j] + step <= 255:
                yield c[:j] + (c[j] + step,) + c[j + 1:], E


def table_seconds(c, E, limit):
    """The estimated time of the code's local table. None for a code that is left out: it
    has no codeword, its only codeword leaves capacities unused, or its table takes too long."""
    words = M.bgs_code_size(c, E)
    if words == 0 or (words == 1 and sum(c)):
        return None
    seconds = words * 2**len(c) * PAIR_SECONDS
    return seconds if seconds <= limit else None


# The coverage bound, in floats (docs/model.md, BGS-CC security)

@lru_cache(maxsize=None)
def binomial(den):
    """rows[n][j] = Pr[Bin(n, 1/den) = j] for n and j up to Q_MAX."""
    p = 1 / den
    rows = np.zeros((Q_MAX + 1, Q_MAX + 1))
    rows[0, 0] = 1.0
    for n in range(1, Q_MAX + 1):
        rows[n, 0] = rows[n - 1, 0] * (1 - p)
        rows[n, 1:] = rows[n - 1, 1:] * (1 - p) + rows[n - 1, :-1] * p
    return rows


def local_table(c, E):
    """f[m][v] of eqs. (21) to (24), exact up to M_CUT signatures at the owner tree."""
    return np.array(M._bgs_local(list(c), E, M_CUT))


def cover_curves(f, L):
    """C[r][u][q], Lemma 1: the probability that the openings of a target are covered at an
    instance that q signatures use, for every r and u of the region."""
    at_leaf = binomial(2**L)                     # of n signatures at an owner, those at one leaf
    at_first = np.stack([binomial(2**u) for u in range(U_MAX + 1)])   # ... at one first owner
    # of j signatures at the target's owner, v are at its leaf and the layer is covered
    covered = at_leaf.copy()
    covered[:, 0] = 0.0
    covered[1:M_CUT + 1, 1:M_CUT + 1] *= f[1:, 1:]
    C = np.zeros((R_MAX + 1, U_MAX + 1, Q_MAX + 1))
    for q in range(1, Q_MAX + 1):
        # step[j][j2], eq. (25): the layer is covered and j2 signatures reach the next owner
        step = np.zeros((q + 1, q + 1))
        for j in range(1, q + 1):
            step[j] = np.convolve(covered[j, :j + 1], at_leaf[q - j, :q - j + 1])
        reach = np.ones(q + 1)
        reach[0] = 0.0
        for r in range(1, R_MAX + 1):
            reach = step @ reach
            C[r, :, q] = at_first[:, q, :q + 1] @ reach
    return C


@lru_cache(maxsize=None)
def instance_load(q_s_log2):
    """load[x][q] = Pr[Bin(2^q_s_log2, 2^-x) = q], the signatures at one of 2^x instances, and
    tail[x], the bound of eq. (31) on more than Q_MAX of them, for x up to H_MAX + B_MAX."""
    q_s = 2**q_s_log2
    assert q_s > Q_MAX + 1
    ln2 = math.log(2)
    log_falling = np.concatenate(([0.0], np.cumsum([math.log(q_s - i) for i in range(Q_MAX + 1)])))
    log_factorial = [math.lgamma(q + 1) for q in range(Q_MAX + 2)]
    load = np.zeros((H_MAX + B_MAX + 1, Q_MAX + 1))
    tail = np.ones(H_MAX + B_MAX + 1)
    for x in range(1, H_MAX + B_MAX + 1):
        log_miss = math.log1p(-(2.0**-x))
        for q in range(Q_MAX + 1):
            load[x, q] = math.exp(log_falling[q] - log_factorial[q] - x * q * ln2
                                  + (q_s - q) * log_miss)
        tail[x] = math.exp(min(0.0, log_falling[Q_MAX + 1] - log_factorial[Q_MAX + 1]
                               - x * (Q_MAX + 1) * ln2))
    return load, tail


def three_bits(d):
    """Each entry with all but its three highest set bits cleared."""
    d = d.astype(np.int64)
    kept = np.zeros_like(d)
    for _ in range(3):
        # the shift in int64 on both sides: numpy 1 would otherwise shift in 32 bits
        exponent = np.maximum(np.frexp(d.astype(float))[1] - 1, 0).astype(np.int64)
        top = np.where(d > 0, np.ones_like(d) << exponent, 0)
        kept |= top
        d ^= top
    return kept


def solve_delta(raw, eta):
    """Per entry the largest usable delta, 0 where there is none, and the acceptance
    probability tau of that delta. raw is the bound divided by tau, eta the share of the
    codeword choices in the power of two above them."""
    with np.errstate(divide='ignore', over='ignore'):
        d = np.minimum(2.0**32, np.floor(2.0**(32 - LAMBDA - MARGIN) / (raw * eta)))
    d = three_bits(d)
    tau = d * eta / 2.0**32
    # eq. (20): all 2^32 counters fail for one of the signatures
    fail_bits = -(Q_S_LOG2 + 2.0**32 * np.log1p(-np.minimum(tau, 0.5)) / math.log(2))
    return np.where((d >= 1) & (fail_bits >= EXHAUSTION_BITS), d, 0), tau


def buckets(x, grain=GRAIN):
    """Steps of `grain` on a log scale."""
    return np.floor(np.log(x) / math.log1p(grain)).astype(np.int64)


def staircase(h, size, sign, verify):
    """Indices of the sets to keep: within each (h, size), those that no other matches or
    beats in both the signing and the verification bucket."""
    if not len(h):
        return np.zeros(0, np.int64)
    sb, vb = buckets(sign), buckets(verify)
    group = h.astype(np.int64) * 2**20 + size.astype(np.int64)
    order = np.lexsort((verify, sign, vb, sb, group))
    g, s = group[order], sb[order]
    first = np.ones(len(order), bool)            # the lowest verification of each signing bucket
    first[1:] = (g[1:] != g[:-1]) | (s[1:] != s[:-1])
    order, g = order[first], g[first]
    v = vb[order]
    gid = np.cumsum(np.r_[True, g[1:] != g[:-1]])
    # a running minimum that starts again in each group: later groups sit lower
    adj = v - gid * (int(v.max() - v.min()) + 2)
    run = np.minimum.accumulate(adj)
    return order[np.r_[True, adj[1:] < run[:-1]]]


def code_bits(N, K):
    """Per r: ceil(log2 N^(r K)), and eta, the share of the codeword choices in 2^that."""
    powers = [N ** (r * K) for r in range(R_MAX + 1)]
    bits = [(x - 1).bit_length() for x in powers]
    return np.array(bits), np.array([x / 2**e for x, e in zip(powers, bits)])


def set_costs(c, E, K, r, u, b, h, delta, ell_n, eta):
    """Size, signing and verification of the few-time signature, eqs. (17) to (19), for sets
    of one code and one K; ell_n and eta are code_bits(N, K). Signing is the expected value,
    in floats; model/model.py rounds the counter search up."""
    n, L = M.N, len(c) - 1
    t = 2**L
    J = t * (c[L] + 3) + sum(2**(d + 1) * c[d] for d in range(L)) - 1
    per_layer = E + sum(c[:L]) + L + 1           # verification calls of a layer, eq. (19)
    G0 = (2.0**u + (r - 1) * t) * J + 2.0**u     # one bucket of one coordinate, eq. (15), plus 1
    tau = delta * eta[r] / 2.0**32               # the acceptance of delta, as solve_delta
    size = 4 + n * K * (b + u + r * (L + 1))                                       # eq. (17)
    blocks = -(-(32 + h + K * (b + u + r * L) + ell_n[r]) // (8 * n))
    sign = K * 2.0**b * G0 - 1 + 1 / tau + (blocks - 1) / eta[r]                   # eq. (18)
    verify = blocks + K * (b + u + r * per_layer) + K - 1                          # eq. (19)
    return size, sign, verify


def centered_scores(C, heights, sign_cap, minimum_graph, kmax):
    """Tighten the address-tail bound where conditional buckets fit Q_MAX.

    Compute one matrix of single-coordinate probabilities per (h, b); discard
    it after taking the Kth powers, rather than retaining a large band per K.
    """
    scores = {}
    for b in range(1, B_MAX + 1):
        max_k = min(kmax, int(sign_cap // ((1 << b) * minimum_graph)))
        if max_k < 2:
            break
        for column, h in enumerate(heights):
            loads = M.centered_loads(Q_S_LOG2, int(h), b, Q_MAX)
            if loads is None:
                continue
            address, buckets, address_tail, bucket_tail = loads
            covered = np.minimum(1.0, C @ np.asarray(buckets).T + bucket_tail)
            address = np.asarray(address)
            power = covered
            for K in range(2, max_k + 1):
                power = power * covered
                score = np.minimum(1.0, power @ address + address_tail)
                scores.setdefault((K, b), []).append((column, score))
    return scores


def code_sets(task):
    """Step 1 for one code. Returns (c, E, the table if new, ints, floats, counts): the ints
    are (K, r, u, b, h, delta), the floats (size, signing, verification, cover bits), the
    counts the (K, r, u, b, h) looked at and those with a delta and within the bounds."""
    c, E, blob, (sign_cap, kmax) = task
    L = len(c) - 1
    f = np.frombuffer(blob).reshape(M_CUT + 1, M_CUT + 1) if blob else local_table(c, E)
    C = cover_curves(f, L)
    W, tail = instance_load(Q_S_LOG2)
    N, t = M.bgs_code_size(c, E), 2**L
    J = t * (c[L] + 3) + sum(2**(d + 1) * c[d] for d in range(L)) - 1
    rr, uu = np.arange(R_MAX + 1)[:, None], np.arange(U_MAX + 1)[None, :]
    G0 = (2.0**uu + (rr - 1) * t) * J + 2.0**uu  # as set_costs, to tell when a b is past the cap
    out_i, out_f, counts = [], [], [0, 0]
    heights = heights_searched()
    cells = (R_MAX - 1) * (U_MAX + 1) * len(heights)             # (r, u, h) per K and b

    def emit(K, r, u, b, h, delta, tau, raw, ell_n, eta):
        ok = (h >= heights[0]) & (h <= heights[-1])
        r, u, b, h, delta, tau, raw = (a[ok] for a in (r, u, b, h, delta, tau, raw))
        size, sign, verify = set_costs(c, E, K, r, u, b, h, delta, ell_n, eta)
        ok = (size + MIN_HYPERTREE(h) < MAX_SIZE) & (sign <= sign_cap)
        counts[1] += int(ok.sum())
        if not ok.any():
            return
        r, u, b, h, delta, tau, raw, size, sign, verify = (
            a[ok] for a in (r, u, b, h, delta, tau, raw, size, sign, verify))
        keep = staircase(h, size, sign, verify)
        out_i.append(np.stack([np.full(len(r), K), r, u, b, h, delta], axis=1)[keep])
        out_f.append(np.stack([size, sign, verify, -np.log2(tau * raw)], axis=1)[keep])

    bs = np.arange(B_MAX + 1)
    with np.errstate(divide='ignore', over='ignore', invalid='ignore'):
        # K = 1: the bound sees h and b only as h + b
        ell_n, eta = code_bits(N, 1)
        raw = C @ W.T + tail
        delta, tau = solve_delta(raw, eta[:, None, None])
        delta[:2] = 0                            # r >= 2
        r, u, x = np.nonzero(delta)
        for b in bs:
            counts[0] += cells
            emit(1, r, u, np.full(len(r), b), x - b, delta[r, u, x], tau[r, u, x], raw[r, u, x],
                 ell_n, eta)
        # K > 1: the buckets thin each coordinate, eq. (27); the K coordinates share the address
        centered = centered_scores(C, heights, sign_cap, G0[2, 0], kmax)
        thinned, power = {}, {}                  # per b: C over the buckets of one coordinate,
        for K in range(2, kmax + 1):             # and its K-th power, built up as K grows
            ell_n, eta = code_bits(N, K)
            for b in bs.tolist():
                if K * 2.0**b * G0[2, 0] > sign_cap:
                    break                        # a b that is past the cap stays past it for larger K
                counts[0] += cells
                if b not in thinned:
                    thinned[b] = power[b] = C @ binomial(2**b).T
                power[b] = power[b] * thinned[b]
                raw = power[b] @ W[heights].T + tail[heights]
                for column, score in centered.get((K, b), ()):
                    raw[..., column] = score
                delta, tau = solve_delta(raw, eta[:, None, None])
                delta[:2] = 0
                r, u, hi = np.nonzero(delta)
                emit(K, r, u, np.full(len(r), b), heights[hi], delta[r, u, hi], tau[r, u, hi],
                     raw[r, u, hi], ell_n, eta)

    new = None if blob else f.tobytes()
    if not out_i:
        return c, E, new, np.zeros((0, 6), np.int64), np.zeros((0, 4)), counts
    I, F = np.concatenate(out_i), np.concatenate(out_f)
    keep = staircase(I[:, 4], F[:, 0], F[:, 1], F[:, 2])       # across K
    return c, E, new, I[keep], F[keep], counts


SETS_FIELDS = ['h', 'K', 'L', 'r', 'b', 'u', 'c', 'E', 'delta', 'cover_bits']
OPTIONS = ('sign_cap', 'kmax', 'max_size', 'q_s_log2', 'security_bits')
FAMILY = ('lmax', 'cmax', 'max_code_seconds', 'rounds')


def region_limits(q_s_log2):
    """The limits of the region that are fixed in this script."""
    heights = heights_searched(q_s_log2)
    return {'r_max': R_MAX, 'u_max': U_MAX, 'b_max': B_MAX,
            'h': [int(heights[0]), int(heights[-1])], 'm_cut': M_CUT}


def totals(F):
    """The sums of size, signing and verification over the sets: they tell when set_costs
    has changed since the sets were kept."""
    return {'size': int(F[:, 0].sum()), 'signing': float(F[:, 1].sum()),
            'verification': int(F[:, 2].sum())}


class Store:
    """The sets of step 1, with the codes they belong to, the codes already done, the counts
    of what was looked at, and the options: those the sets depend on, which a later run has
    to repeat, and those of the code family, which it may widen, with the rounds of
    neighbours done so far. On disk the sets are the rows of `path`, a CSV in the order step
    1 leaves them in, by height, size and signing; the rest is in the .json beside it. Size,
    signing and verification are not in the file: set_costs gives them."""

    def __init__(self, path, options):
        self.path, self.options, self.family = path, options, {}
        self.codes, self.done, self.counts = [], set(), [0, 0]
        self.I, self.F, self.owner = np.zeros((0, 6), np.int64), np.zeros((0, 4)), np.zeros(0, np.int64)
        self.new, self.pending = [], 0
        if os.path.exists(path):
            self.load(options)
        elif options is None:
            raise SystemExit(f'{path} does not exist: run the search first')

    @property
    def summary(self):
        return os.path.splitext(self.path)[0] + '.json'

    def load(self, options):
        with open(self.summary) as fh:
            saved = json.load(fh)
        region = {key: saved['region'][key] for key in OPTIONS}
        if options is None:
            self.options = region
        elif region != options:
            raise SystemExit(f'{self.path} was made with {region}, this run asks for {options}.\n'
                             'Use the same options, or another --sets.')
        self.family = {key: saved['region'][key] for key in FAMILY}
        self.counts = [saved['parameter_sets'], saved['within_bounds']]
        self.done = {code_of(text) for text in saved['codes']}
        index, ints, owner, bits = {}, [], [], []
        with open(self.path, newline='') as fh:
            reader = csv.reader(fh)
            assert next(reader) == SETS_FIELDS, self.path
            for h, K, L, r, b, u, c, E, delta, cover_bits in reader:
                code = (tuple(int(x) for x in c.split()), int(E))
                assert len(code[0]) == int(L) + 1, (self.path, c, L)
                owner.append(index.setdefault(code, len(index)))
                ints.append((int(K), int(r), int(u), int(b), int(h), int(delta)))
                bits.append(float(cover_bits))
        assert len(ints) == saved['stored'], (self.path, len(ints), saved['stored'])
        self.codes = list(index)
        self.I = np.array(ints, np.int64).reshape(-1, 6)
        self.owner = np.array(owner, np.int64)
        self.F = np.zeros((len(ints), 4))
        self.F[:, 3] = bits
        by_code = np.argsort(self.owner, kind='stable')
        ends = np.cumsum(np.bincount(self.owner, minlength=len(self.codes)))
        for k, (c, E) in enumerate(self.codes):
            rows = by_code[ends[k - 1] if k else 0:ends[k]]
            N = M.bgs_code_size(c, E)
            for K in np.unique(self.I[rows, 0]).tolist():
                at = rows[self.I[rows, 0] == K]
                _, r, u, b, h, delta = self.I[at].T
                costs = set_costs(c, E, K, r, u, b, h, delta, *code_bits(N, K))
                self.F[at, :3] = np.stack(costs, axis=1)
        now, then = totals(self.F), saved['totals']
        if not ((now['size'], now['verification']) == (then['size'], then['verification'])
                and math.isclose(now['signing'], then['signing'], rel_tol=1e-9)):
            raise SystemExit(f'{self.path} was kept under other costs of the few-time signature '
                             f'({then}, now {now}): run the search again')

    def add(self, c, E, I, F, counts):
        self.done.add((c, E))
        self.counts = [a + b for a, b in zip(self.counts, counts)]
        if len(I):
            self.codes.append((c, E))
            self.new.append((len(self.codes) - 1, I, F))
            self.pending += len(I)
            if self.pending > 2_000_000:         # bounds the memory
                self.prune()

    def prune(self):
        if self.new:
            self.I = np.concatenate([self.I] + [I for _, I, _ in self.new])
            self.F = np.concatenate([self.F] + [F for _, _, F in self.new])
            self.owner = np.concatenate([self.owner] + [np.full(len(I), k) for k, I, _ in self.new])
            self.new, self.pending = [], 0
            keep = staircase(self.I[:, 4], self.F[:, 0], self.F[:, 1], self.F[:, 2])
            self.I, self.F, self.owner = self.I[keep], self.F[keep], self.owner[keep]

    def save(self):
        self.prune()
        q_s_log2 = self.options['q_s_log2']
        saved = {
            'parameter_sets': self.counts[0],    # (code, K, r, u, b, h) looked at
            'within_bounds': self.counts[1],     # of them: a delta exists, size and signing fit
            'stored': len(self.I),               # left by step 1: the rows of the CSV
            'totals': totals(self.F),            # of size, signing and verification, see totals
            'region': dict(self.options, **self.family, **region_limits(q_s_log2)),
            'grain': GRAIN,
            'margin_bits': MARGIN,
            'codes': [code_text(code) for code in sorted(self.done)],    # the codes done
        }
        with open(self.path + '.tmp', 'w', newline='') as fh:
            writer = csv.writer(fh, lineterminator='\n')
            writer.writerow(SETS_FIELDS)
            for (K, r, u, b, h, delta), k, bits in zip(self.I.tolist(), self.owner.tolist(),
                                                       self.F[:, 3].tolist()):
                c, E = self.codes[k]
                writer.writerow([h, K, len(c) - 1, r, b, u, ' '.join(map(str, c)), E, delta,
                                 round(bits, 3)])
        with open(self.summary + '.tmp', 'w') as fh:
            json.dump(saved, fh, indent=1)
            fh.write('\n')
        os.replace(self.path + '.tmp', self.path)
        os.replace(self.summary + '.tmp', self.summary)


def code_text(code):
    """A code in the .json of the sets: its capacities as in the CSV, then '|' and E."""
    return ' '.join(map(str, code[0])) + '|' + str(code[1])


def code_of(text):
    c, E = text.split('|')
    return tuple(int(x) for x in c.split()), int(E)


def unbeaten(size, sign, rho, keygen, grain):
    """Indices of the candidates that no other matches or beats in size, KeyGen, SigGen and
    rho together. SigGen and rho are compared in steps of `grain`; of the candidates in the
    same step of both and with the same KeyGen, the smallest stands for all."""
    if not len(size):
        return np.zeros(0, np.int64)
    s, v = buckets(sign, grain), buckets(rho, grain)
    s, v = s - s.min(), v - v.min()
    level = np.unique(keygen, return_inverse=True)[1].ravel()
    order = np.lexsort((size, v, s, level))
    ls, ss, vs = level[order], s[order], v[order]
    stands = order[np.r_[True, (ls[1:] != ls[:-1]) | (ss[1:] != ss[:-1]) | (vs[1:] != vs[:-1])]]
    # best[i][j]: the smallest size at SigGen step below i and rho step below j, over the
    # KeyGen levels gone through so far
    best = np.full((s.max() + 2, v.max() + 2), np.inf)
    keep = []
    for lv in np.unique(level[stands]):          # from the cheapest KeyGen up
        sel = stands[level[stands] == lv]
        i, j = s[sel] + 1, v[sel] + 1
        here = best.copy()
        here[i, j] = np.minimum(here[i, j], size[sel])
        here = np.minimum.accumulate(np.minimum.accumulate(here, axis=0), axis=1)
        keep.append(sel[(size[sel] < best[i, j]) & (size[sel] < here[i - 1, j])
                        & (size[sel] < here[i, j - 1])])
        best = here
    return np.concatenate(keep)


def frontier(store, grain):
    """Step 2. Returns the indices of the sets that some hypertree of the grid turns into a
    candidate nothing beats, and those candidates per scheme as (set, d, w). Candidates are
    compared within a scheme and a w, so each w keeps all of its own."""
    h, size, sign, verify = store.I[:, 4], store.F[:, 0], store.F[:, 1], store.F[:, 2]
    rows_at = {int(x): np.flatnonzero(h == x) for x in np.unique(h)}
    keep, candidates = np.zeros(len(h), bool), {}
    for scheme in M.BGS_SCHEMES:
        found = set()
        for w in M.bgs_w(scheme):
            trees = [(t, M.hypertree_metrics(*t)) for t in M.bgs_hypertrees(scheme, rows_at)
                     if t[2] == w]
            # with the average verification, then with the worst case where it differs
            worst = any(m['sv'] != m['sv_worst'] for _, m in trees)
            for sv in ('sv', 'sv_worst') if worst else ('sv',):
                parts = []
                for (hh, d, _, _), m in trees:
                    rows = rows_at[hh]
                    total = size[rows] + m['size']
                    rows, total = rows[total < MAX_SIZE], total[total < MAX_SIZE]
                    if not len(rows):
                        continue
                    sg, rho = sign[rows] + m['sg'], (verify[rows] + m[sv]) / total
                    # under one hypertree, the smallest of each (SigGen, rho) step is enough
                    cell = buckets(sg, grain) * 2**20 + buckets(rho, grain) + 2**19
                    order = np.lexsort((total, cell))
                    pick = order[np.r_[True, cell[order][1:] != cell[order][:-1]]]
                    parts.append((rows[pick], np.full(len(pick), d), total[pick], sg[pick],
                                  np.full(len(pick), float(m['kg'])), rho[pick]))
                if not parts:
                    continue
                rows, d, total, sg, kg, rho = (np.concatenate(x) for x in zip(*parts))
                best = unbeaten(total, sg, rho, kg, grain)
                keep[rows[best]] = True
                found.update((int(row), int(dd), w) for row, dd in zip(rows[best], d[best]))
        candidates[scheme] = sorted(found)
    return np.flatnonzero(keep), candidates


def open_ends(store, rows):
    """Codes of the family and neighbours of the frontier's codes that are not in the store:
    those whose table is over the time limit, and those another run would search."""
    family = set(code_family(store.family['lmax'], store.family['cmax']))
    near = {nb for k in set(store.owner[rows].tolist()) for nb in code_neighbours(*store.codes[k])}
    costs = [table_seconds(*code, store.family['max_code_seconds'])
             for code in (family | near) - store.done if M.bgs_code_size(*code) > 1]
    return sum(cost is None for cost in costs), sum(cost is not None for cost in costs)


def write_csv(store, rows, candidates, path):
    """The sets `rows` of the store, sorted, each with its hypertrees per scheme. Checks
    every set against the explorer's model on the way."""
    trees = {scheme: {} for scheme in candidates}
    for scheme, found in candidates.items():
        for row, d, w in found:
            trees[scheme].setdefault(row, []).append((w, d))
    out = []
    for i in rows:
        K, r, u, b, h, delta = (int(x) for x in store.I[i])
        c, E = store.codes[store.owner[i]]
        size, sign, verify, bits = (float(x) for x in store.F[i])
        m = M.bgs_fts_metrics(h, K, len(c) - 1, r, b, u, list(c), E, delta)
        assert m['size'] == size and m['sv'] == verify and abs(m['sg'] - sign) <= 1, (store.I[i], c, E)
        out.append((h, K, len(c) - 1, r, b, u, c, E, delta, round(bits, 3))
                   + tuple(' '.join(f'{d}/{w}' for w, d in sorted(trees[scheme].get(i, ())))
                           for scheme in candidates))
    with open(path, 'w', newline='') as fh:
        writer = csv.writer(fh, lineterminator='\n')
        writer.writerow(['h', 'K', 'L', 'r', 'b', 'u', 'c', 'E', 'delta', 'cover_bits']
                        + list(candidates))
        for h, K, L, r, b, u, c, E, delta, bits, *per_scheme in sorted(out):
            writer.writerow([h, K, L, r, b, u, ' '.join(map(str, c)), E, delta, bits] + per_scheme)


def write_candidates(store, rows, candidates, out, grain):
    """q<Q>_fts.csv, the candidates of step 2, and the .json beside it: what was searched
    and what was kept. Returns the counts of open_ends."""
    os.makedirs(os.path.dirname(out), exist_ok=True)
    write_csv(store, rows, candidates, out)
    too_slow, not_searched = open_ends(store, rows)
    summary = {
        'codes': len(store.done),
        'parameter_sets': store.counts[0],       # (code, K, r, u, b, h) looked at
        'within_bounds': store.counts[1],        # of them: a delta exists, size and signing fit
        'stored': len(store.I),                  # left by step 1
        'sets': len(rows),
        'candidates': {scheme: len(found) for scheme, found in candidates.items()},
        'too_slow': too_slow,                    # codes left out: the table takes too long
        'not_searched': not_searched,            # codes another run would search
        'region': dict(store.options, **store.family, **region_limits(store.options['q_s_log2'])),
        'grain': [GRAIN, grain],
        'margin_bits': MARGIN,
    }
    with open(os.path.splitext(out)[0] + '.json', 'w') as fh:
        json.dump(summary, fh, indent=1)
        fh.write('\n')
    return too_slow, not_searched


def frontier_only(budget, grain=GRAIN, sets=None, out=None, quiet=False):
    """Step 2 for a budget, from its sets: writes q<Q>_fts.csv and .json, and returns the
    number of sets and, per scheme, of candidates."""
    start = time.time()
    store = Store(sets or os.path.join(ROOT, M.bgs_sets_path(budget)), None)
    asked = {'q_s_log2': budget, 'max_size': MAX_SIZE, 'security_bits': LAMBDA}
    kept = {key: store.options[key] for key in asked}
    if kept != asked:
        raise SystemExit(f'{store.path} was searched for {kept}, parameters.json asks for {asked}: '
                         'run the search again')
    if not len(store.I):
        raise SystemExit(f'{store.path}: no set is within the bounds')
    rows, candidates = frontier(store, grain)
    out = out or os.path.join(ROOT, M.bgs_path(budget))
    write_candidates(store, rows, candidates, out, grain)
    counts = {scheme: len(found) for scheme, found in candidates.items()}
    if not quiet:
        print(f'2^{budget}: {len(rows):,} of {len(store.I):,} sets in the candidates nothing '
              f'beats ({", ".join(f"{s} {n:,}" for s, n in counts.items())}), '
              f'{time.time() - start:.0f} s, wrote {os.path.relpath(out, ROOT)}', flush=True)
    return len(rows), counts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument('--budget', default=str(Q_S_LOG2),
                    help='log2 of the signatures to search for (default: that of parameters.json);\n'
                         'with --frontier-only also "all": every budget that has sets')
    ap.add_argument('--jobs', type=int, default=os.cpu_count())
    ap.add_argument('--sign-cap', type=float, default=27,
                    help='log2 of the compressions a few-time signature may take to sign')
    ap.add_argument('--lmax', type=int, default=8)
    ap.add_argument('--cmax', type=int, default=4)
    ap.add_argument('--kmax', type=int, default=8)
    ap.add_argument('--refine', type=int, default=1,
                    help="rounds of neighbours of the candidates' codes, in this run")
    ap.add_argument('--max-code-seconds', type=float, default=60,
                    help='leave out codes whose table is estimated to take longer')
    ap.add_argument('--grain', type=float, default=GRAIN,
                    help='step 2: SigGen and rho closer than this count as equal')
    ap.add_argument('--codes', type=int,
                    help='stop each round after this many codes, cheapest first (a trial run)')
    ap.add_argument('--frontier-only', action='store_true', help='repeat step 2 from the sets')
    ap.add_argument('--sets', help='the sets of step 1 (default: bgs_cc/q<budget>_sets.csv)')
    ap.add_argument('--tables', default=os.path.join(OUT, 'tables.sqlite'),
                    help='the cache of the local tables')
    ap.add_argument('--out', help='default: build/bgs_cc/q<budget>_fts.csv')
    args = ap.parse_args()

    if args.frontier_only:
        if args.budget == 'all':
            if args.sets or args.out:
                ap.error('--sets and --out go with one budget')
            budgets = M.bgs_budgets()
        else:
            budgets = [int(args.budget)]
        for budget in budgets:
            frontier_only(budget, args.grain, args.sets, args.out)
        return

    if args.budget == 'all':
        ap.error('--budget all goes with --frontier-only')
    args.budget = int(args.budget)
    args.sets = args.sets or os.path.join(ROOT, M.bgs_sets_path(args.budget))
    args.out = args.out or os.path.join(ROOT, M.bgs_path(args.budget))

    set_budget(args.budget)
    region = {'sign_cap': args.sign_cap, 'kmax': args.kmax, 'max_size': MAX_SIZE,
              'q_s_log2': Q_S_LOG2, 'security_bits': LAMBDA}
    store = Store(args.sets, region)
    start = time.time()

    def step2(label):
        if not len(store.I):
            raise SystemExit('no set is within the bounds')
        rows, candidates = frontier(store, args.grain)
        print(f'  {label}: {len(rows):,} sets in the candidates nothing beats '
              f'({", ".join(f"{s} {len(x):,}" for s, x in candidates.items())}), '
              f'{time.time() - start:.0f} s', flush=True)
        return rows, candidates

    db = sqlite3.connect(args.tables)
    db.execute('CREATE TABLE IF NOT EXISTS f (key TEXT PRIMARY KEY, data BLOB)')
    cached = dict(db.execute('SELECT key, data FROM f'))

    def cache_key(c, E):
        return f"{','.join(map(str, c))}|{E}|{M_CUT}"

    def tasks(codes):                            # runs in a thread of the pool
        for c, E in codes:
            yield c, E, cached.get(cache_key(c, E)), (2.0**args.sign_cap, args.kmax)

    store.family = {'lmax': max(args.lmax, store.family.get('lmax', 0)),
                    'cmax': max(args.cmax, store.family.get('cmax', 0)),
                    'max_code_seconds': args.max_code_seconds,
                    'rounds': store.family.get('rounds', 0)}
    todo = set(code_family(store.family['lmax'], store.family['cmax']))
    # spawn on every system: the workers take the budget when they start
    with multiprocessing.get_context('spawn').Pool(args.jobs, set_budget, (args.budget,)) as pool:
        for rnd in range(args.refine + 1):
            costs = {code: table_seconds(*code, args.max_code_seconds) for code in todo}
            codes = sorted((code for code, cost in costs.items() if cost is not None),
                           key=lambda code: (costs[code], code))
            if args.codes:
                codes = codes[:args.codes]
            codes = [code for code in codes if code not in store.done]
            if rnd and not codes:
                break
            if codes:
                new = [code for code in codes if cache_key(*code) not in cached]
                print(f'round {rnd}: {len(codes):,} codes, {len(new):,} tables to compute (about '
                      f'{sum(costs[code] for code in new) / 3600:.1f} core hours)', flush=True)
                saved = time.time()
                for n, (c, E, blob, I, F, counts) in enumerate(
                        pool.imap_unordered(code_sets, tasks(codes)), 1):
                    if blob:
                        db.execute('INSERT OR REPLACE INTO f VALUES (?, ?)',
                                   (cache_key(c, E), blob))
                        cached[cache_key(c, E)] = blob
                    store.add(c, E, I, F, counts)
                    if n == len(codes) or (n % 50 == 0 and time.time() - saved > 300):
                        db.commit()
                        store.save()
                        saved = time.time()
                        print(f'  {n:,}/{len(codes):,} codes, {len(store.I):,} sets kept, '
                              f'{time.time() - start:.0f} s', flush=True)
            if rnd and not args.codes:
                store.family['rounds'] += 1
            store.save()
            rows, candidates = step2(f'after round {rnd}')
            todo = {nb for k in set(store.owner[rows].tolist())
                    for nb in code_neighbours(*store.codes[k])}

    too_slow, not_searched = write_candidates(store, rows, candidates, args.out, args.grain)
    print(f'{len(store.done):,} codes searched, {store.family["rounds"]} rounds of neighbours, '
          f'{too_slow:,} codes too slow, {not_searched:,} more for another run; '
          f'{len(store.I):,} sets kept in {store.path}')
    print(f'wrote {len(rows):,} sets to {args.out}')


if __name__ == '__main__':
    main()
