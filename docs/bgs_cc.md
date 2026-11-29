# BGS-CC search

BGS-CC is the few-time signature of Ren and Yu, "Shorter Hash-Based Signatures via Guarded Sharing
in a DAG Model" ([ePrint 2026/2502](https://eprint.iacr.org/2026/2502)). The explorer shows it
under a hypertree, as the schemes BGS and W+C_BGS of [model.md](model.md#bgs-cc). Its parameter
sets come from a search, `scripts/bgs_cc_search.py`, and `bgs_cc/` holds the results:
`q<Q>_fts.csv` has the sets for 2^Q signatures at 128 bits with n = 16, one file per signature
budget of the explorer, and for each set the hypertrees under which the explorer shows it.

| Column | Meaning |
|---|---|
| h | hypertree height: the instance is one of 2^h |
| K | coordinates |
| L | height of a tree, t = 2^L leaves |
| r | layers |
| b | B = 2^b buckets per coordinate |
| u | O = 2^u trees in the first layer |
| c | chain capacities c_0 to c_L, separated by spaces |
| E | the sum of the chain depths |
| delta | threshold of the 32-bit rejection value |
| cover_bits | -log2 of the coverage bound at the 2^Q signatures of the file, as the search computed it |
| BGS, W+C_BGS | the hypertrees of the set's candidates in that scheme, as d/w, separated by spaces |

`q<Q>_fts.json` says what was searched for that budget: the codes, the parameter sets looked at,
the sets within the bounds, the candidates kept and the region.

## The search

    python3 scripts/bgs_cc_search.py [--budget Q] [--jobs N]

The script needs numpy and nothing outside the repository. Sizes and costs are those of
`tests/model.py`. The coverage bound of the paper, eqs. (21) to (31), is evaluated in floats on
the exact local table of `tests/model.py`, and delta is the largest threshold, of at most three
set bits, that keeps the bound at 2^-128.002 and the failure of the counter search over all
signatures at 2^-64.

1. Per code, every (K, r, u, b, h) with such a delta, below the size bound and within the
   signing cap of 2^27 compressions. Of the sets with the same height and size, it drops those
   that another matches or beats in both signing and verification, within 1%.
2. Each set under each hypertree of its height. For each scheme and each w, a candidate stays if
   no other beats it in size, KeyGen, SigGen and rho, with the average or the worst-case
   verification, where SigGen and rho within 1% count as equal.

So each w has its own frontier, and the two steps together can be off by about 2% in SigGen and
rho.

| Budget | Codes | (code, K, r, u, b, h) looked at | Sets | BGS candidates | W+C_BGS candidates | h searched | Codes not searched yet |
|---|---|---|---|---|---|---|---|
| 2^20 | 14,203 | 53.1 billion | 24,572 | 123,313 | 82,929 | 1 to 52 | 7,793 |
| 2^24 | 14,045 | 53.5 billion | 22,809 | 123,274 | 83,330 | 4 to 56 | 7,475 |
| 2^28 | 14,120 | 53.8 billion | 22,518 | 117,878 | 79,911 | 8 to 60 | 7,579 |
| 2^32 | 14,106 | 53.7 billion | 22,183 | 109,591 | 74,817 | 12 to 64 | 7,330 |
| 2^36 | 13,983 | 53.3 billion | 21,735 | 101,059 | 69,337 | 16 to 68 | 7,170 |
| 2^40 | 14,086 | 53.7 billion | 19,388 | 91,458 | 63,886 | 20 to 72 | 7,264 |
| 2^44 | 14,093 | 49.6 billion | 17,959 | 81,419 | 57,404 | 24 to 72 | 7,349 |
| 2^48 | 14,191 | 45.9 billion | 18,050 | 73,627 | 52,650 | 28 to 72 | 7,496 |
| 2^52 | 14,131 | 41.7 billion | 16,901 | 65,313 | 47,038 | 32 to 72 | 7,095 |
| 2^56 | 14,059 | 37.4 billion | 17,233 | 59,599 | 43,656 | 36 to 72 | 7,161 |
| 2^60 | 13,981 | 33.1 billion | 16,787 | 53,881 | 39,801 | 40 to 72 | 7,020 |

The range of h moves with the budget, 20 to 72 at 2^40, and stops at 72, the largest height the
[bgs-cc](https://github.com/nekomelisa/bgs-cc) implementation of the scheme supports.

The sets of step 1 stay in `bgs_cc/q<Q>_fts_store.npz` and the local tables of the codes in
`bgs_cc/tables.sqlite`, neither in git; the tables do not depend on the budget, so the budgets
share them. `--frontier-only` repeats step 2 from the stored sets, and a further run of the
script searches one more round of codes.

## Where the files come from

Step 1 was run on 24 November 2026 (2^40) and 26 November (the other budgets) by an earlier
version of the script, which took the coverage bound, the code family, the solved threshold and
the frontier of step 2 from bgs-cc (`bench/params.py`, `bench/search.py`, commit 1fa4397). Step 2
was run again on 28 November with this script, from the stored sets, when the cost of the
hypertrees changed for w = 32, 64 and 128 ([model.md](model.md#wots)).

`scripts/bgs_cc_search.py` computes all of that itself, from the paper, and was compared with the
earlier version:

- Step 1 on 53 codes at 2^24, 2^40 and 2^56 gives the same 6.7 million sets with the same values,
  bit for bit, and the local tables of these codes agree in every entry used. Of the sets stored
  at 2^40, it finds all 40,011 of 435 codes, with the same delta, size, signing and verification;
  the cover bits, stored on another machine, agree to 6e-14.
- Step 2 on the stored sets gave seven of the eleven files of November byte for byte, those of
  2^36 to 2^60. The other four held the same sets and five candidates more, of 1.7 million in
  the eleven files. Each of the five was tied with a candidate that both versions list: the same
  w, size and KeyGen, and the same step of SigGen and rho. Of tied candidates one stands for all;
  the earlier version left the choice to an unstable sort, this one takes the first, so the
  files of 28 November do not list the five.
- Whole runs of both versions on a small family of codes at 2^20, 2^28, 2^48 and 2^60 give the
  same sets and the same candidates, but for one such tie at 2^20.

`tests/test_model.py` keeps a part of the comparison: at three budgets, step 1 has to find every
set the file has of two codes, with the file's delta and cover bits.

## What the numbers rest on

- The region: K up to 8, r up to 64, u up to 12, b up to 16, h as in the table. Sets outside it
  were not considered, and some sets of the files sit on its edges.
- **The codes come from a local search that has not converged.** Every run covers the family
  c = (first, middle x (L - 1), last) with capacities up to 4 and L up to 8, and one round of
  neighbours: the codes one step in one capacity away from a code on the frontier. At 2^40, 791 of
  the 936 codes of the file come from that round. The last column of the table counts the
  neighbours of a file's codes that are not searched yet, and about 129 codes per budget were
  left out because their table is estimated to take over a minute (`too_slow` in the JSON). In a
  trial at 2^40 with 603 of the unsearched codes, those around the smallest candidates, a third
  of the candidates then came from the new codes: the smallest W+C_BGS candidate within the
  report's bounds went from 4,160 B to 4,112 B, the smallest BGS one stayed at 4,644 B.
- `cover_bits` is a float evaluation with a margin of 0.002 bits. The rigorous checker of bgs-cc
  (`bench/params.py`, directed rounding) was run on the files of November, at 2^40 on 40 sets:
  six behind the smallest candidates, the eight lowest in cover bits among the small codes, six
  with K > 1 and 20 spread over the file. It accepts all of them, within 0.0005 bits of the file.
  At each of the other budgets it was run on ten sets, at that budget: the three lowest in cover
  bits among the small codes, two with K > 1 and five spread over the file. It accepts all 100,
  within 0.0005 bits.
- `tests/model.py` evaluates the bound set by set: it reproduces the 128-bit rows of the paper's
  Table 6, and `tests/test_model.py` repeats it for a sample of every file.
  `scripts/bgs_cc_check.py [--budget Q]` runs it over all sets of a file (numpy, about 50 minutes
  on two cores). On 24 November 2026 every one of the 19,400 sets the 2^40 file then had was
  within 0.0005 bits of its `cover_bits`, the rounding of the file, and the lowest at 128.0020
  bits. On 26 November the same held for all 200,599 sets of the ten other budgets, each checked
  at its own budget, and on 28 November for the 6,874 sets that the new step 2 brought into the
  files.
  The search and this evaluation share the local table of a code and nothing after it.
- The bound is the coverage model of the paper, a preprint.
