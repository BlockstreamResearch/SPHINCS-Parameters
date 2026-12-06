#!/usr/bin/env python3
"""Evaluates the coverage bound of every parameter set of bgs_cc/q<Q>_sets.csv
again and compares it with the file's cover_bits. The local table of each code
is the exact one of model/model.py; the sums after it are those of its
bgs_cover_bits, with numpy, and what depends on the code alone is computed once
for all the sets of the code, of every budget asked for.
scripts/bgs_cc_search.py sums over its whole region at once. The two reuse the
same local table and the centered address and bucket loads for high-mean sets.

    python3 scripts/bgs_cc_check.py [jobs [codes]] [--budget Q | --budget all]

Needs numpy. The largest codes take a minute each; `codes` stops after that
many, smallest first; --budget Q checks the sets of another budget than that
of parameters.json, --budget all those of every budget. A set with more than
150 bits is only checked to have them: the tail bound used here stops near
2^-170, below the search's own.
"""
import os
import sys
import time
from functools import lru_cache
from math import exp, lgamma, log, log1p, log2
from multiprocessing import get_context

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'model'))
import model as M  # noqa: E402

M_CUT = 24                                     # as the search: the local table is exact up to here
Q_TOP = 160                                    # the most signatures at one instance that are summed
ROUNDING = 6e-4                                # the file rounds to 0.001
SPARE = 150                                    # bits from which the values are not compared


@lru_cache(maxsize=None)
def binom(den):
    """rows[n][j] = Pr[Bin(n, 1/den) = j] for n and j up to Q_TOP."""
    p = 1 / den
    rows = np.zeros((Q_TOP + 1, Q_TOP + 1))
    rows[0, 0] = 1.0
    for n in range(1, Q_TOP + 1):
        rows[n, 0] = rows[n - 1, 0] * (1 - p)
        rows[n, 1:] = rows[n - 1, 1:] * (1 - p) + rows[n - 1, :-1] * p
    return rows


class Code:
    """What the bound needs of one code, whatever the set: the local table, and from it,
    per number q of signatures at an instance, the matrix of one layer and the vector
    after r layers. Both are built when a set first asks for them."""

    def __init__(self, c, E):
        f = np.array(M._bgs_local(list(c), E, M_CUT))
        self.own = binom(2**(len(c) - 1))      # of n signatures at an owner, those at one leaf
        self.a = self.own.copy()               # ... and the layer is covered
        self.a[:, 0] = 0.0
        self.a[1:M_CUT + 1, 1:M_CUT + 1] *= f[1:M_CUT + 1, 1:M_CUT + 1]
        self.layers = {}

    def reach(self, q, r):
        if q not in self.layers:
            step = np.zeros((q + 1, q + 1))
            for j in range(1, q + 1):
                step[j] = np.convolve(self.a[j, :j + 1], self.own[q - j, :q - j + 1])
            vec = np.ones(q + 1)
            vec[0] = 0.0
            self.layers[q] = step, [vec]
        step, vecs = self.layers[q]
        while len(vecs) <= r:
            vecs.append(step @ vecs[-1])
        return vecs[r]


def cover_bits(cfg, code, q_s):
    """M.bgs_cover_bits for one set at q_s signatures, given the Code of its code."""

    def log_choose(q):
        return sum(log(q_s - i) for i in range(q)) - lgamma(q + 1)

    h, K, L, r, b, u, c, E, delta = (cfg[k] for k in M.BGS_FTS_FIELDS)
    x = h + b if K == 1 else h

    def log_tail(q):
        return min(0.0, log_choose(q + 1) - x * (q + 1) * log(2))

    loads = None
    if K > 1 and q_s > 0:
        exponent = int(q_s).bit_length() - 1
        if exponent >= 0 and q_s == 2**exponent:
            loads = M.centered_loads(exponent, h, b, Q_TOP)
    if loads is None:
        q_max = 8
        while q_max < Q_TOP and log_tail(q_max) > -170 * log(2):
            q_max += 1
    else:
        q_max = Q_TOP
    first = binom(2**u)
    cover = np.zeros(q_max + 1)
    for q in range(1, q_max + 1):
        cover[q] = first[q, :q + 1] @ code.reach(q, r)
    if loads is not None:
        weights, rows, address_tail, bucket_tail = loads
        conditional = np.minimum(1.0, np.asarray(rows) @ cover + bucket_tail)
        total = min(1.0, address_tail + np.asarray(weights) @ (conditional ** K))
    else:
        if K > 1:
            cover = (binom(2**b)[:q_max + 1, :q_max + 1] @ cover) ** K
        pmf = np.array([0.0] + [exp(log_choose(q) - x * q * log(2) + (q_s - q) * log1p(-2.0**-x))
                                for q in range(1, q_max + 1)])
        total = exp(log_tail(q_max)) + pmf @ cover
    words = M.bgs_code_size(c, E)**(r * K)
    accept = (delta / 2**32) * words / 2**((words - 1).bit_length())
    return -log2(accept * total)


def one_code(task):
    """The cover bits of the sets of one code: (budget, set) for each."""
    (c, E), sets = task
    code = Code(c, E)
    return [(budget, cfg, cover_bits(cfg, code, 2**budget)) for budget, cfg in sets]


def main():
    args = sys.argv[1:]
    budgets = [M.PARAMETERS['bgs_cc']['q_s_log2']]
    if '--budget' in args:
        at = args.index('--budget')
        budgets = M.bgs_budgets() if args[at + 1] == 'all' else [int(args[at + 1])]
        del args[at:at + 2]
    jobs = int(args[0]) if args else os.cpu_count()
    groups = {}
    for budget in budgets:
        for cfg in M.bgs_sets_rows(budget):
            groups.setdefault((tuple(cfg['c']), cfg['E']), []).append((budget, cfg))
    # cheapest tables first: a table costs about (codewords) * 2^(L + 1)
    codes = sorted(groups.items(), key=lambda g: M.bgs_code_size(g[0][0], g[0][1]) * 2**len(g[0][0]))
    if len(args) > 1:
        codes = codes[:int(args[1])]
    start, done = time.time(), 0
    stats = {budget: {'sets': 0, 'worst': 0.0, 'lowest': float('inf'), 'bad': 0} for budget in budgets}
    with get_context('spawn').Pool(jobs) as pool:    # spawn everywhere, so every system runs alike
        for n, results in enumerate(pool.imap(one_code, codes), 1):
            for budget, cfg, bits in results:
                at = stats[budget]
                done += 1
                at['sets'] += 1
                at['lowest'] = min(at['lowest'], bits)
                if cfg['bits'] < SPARE:
                    at['worst'] = max(at['worst'], abs(bits - cfg['bits']))
                if bits < min(cfg['bits'], SPARE) - ROUNDING or (
                        cfg['bits'] < SPARE and abs(bits - cfg['bits']) > ROUNDING):
                    at['bad'] += 1
                    print('DIFFERS', f'2^{budget}', {k: cfg[k] for k in M.BGS_FTS_FIELDS},
                          'file', cfg['bits'], 'here', bits)
            if n % 50 == 0 or n == len(codes):
                print(f'{n}/{len(codes)} codes, {done} sets, {time.time() - start:.0f} s', flush=True)
    for budget, at in stats.items():
        if at['sets']:
            print(f"2^{budget}: {at['sets']} sets: lowest {at['lowest']:.4f} bits, largest difference "
                  f"to the file {at['worst']:.5f} bits, {at['bad']} below the file or off by more "
                  f"than {ROUNDING}")
    return 1 if any(at['bad'] for at in stats.values()) else 0


if __name__ == '__main__':
    sys.exit(main())
