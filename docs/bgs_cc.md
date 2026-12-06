# BGS-CC search

BGS-CC is the few-time signature of Ren and Yu, "Shorter Hash-Based Signatures via Guarded Sharing
in a DAG Model" ([ePrint 2026/2502](https://eprint.iacr.org/2026/2502)). The explorer shows it
under a hypertree, as the schemes BGS and W+C_BGS of [model.md](model.md#bgs-cc). Its parameter
sets come from a search, `scripts/bgs_cc_search.py`, for 2^Q signatures at 128 bits with n = 16.
The results are two pairs of files per signature budget of the explorer:

- `bgs_cc/q<Q>_sets.csv`, in git: the sets the search kept, step 1 below. They depend on BGS-CC,
  the bounds and the region, and not on the hypertrees. `q<Q>_sets.json` says what was searched:
  the parameter sets looked at, those within the bounds, the region and the codes done.
- `build/bgs_cc/q<Q>_fts.csv`, generated: those of the sets that are candidates of the explorer,
  each with the hypertrees under which it is one, step 2. `q<Q>_fts.json` adds the counts of
  what was kept. `make data` writes both from the sets, so a change of the hypertree costs needs
  no new search and changes no file in git.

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
| BGS, W+C_BGS | in `q<Q>_fts.csv` only: the hypertrees of the set's candidates in that scheme, as d/w, separated by spaces |

The rows of `q<Q>_sets.csv` are in the order of step 1: by height, size and signing cost.

## The search

    python3 scripts/bgs_cc_search.py [--budget Q] [--jobs N]
    python3 scripts/bgs_cc_search.py --frontier-only --budget all

The first line searches a budget, both steps. The second repeats step 2 for every budget from
the sets in git, in about a minute.

The script needs numpy and nothing outside the repository. Sizes and costs are those of
`model/model.py`. The coverage bound of the paper, eqs. (21) to (31), is evaluated in floats on
the local table of a code (c, E), eqs. (21) to (24), which `model/model.py` computes exactly. The
threshold delta is the largest, of at most three set bits, that keeps the bound at or below
2^-128.002 and the failure of the counter search, over all signatures, at or below 2^-64.

The codes searched are the family c = (first, middle x (L - 1), last) with capacities up to 4
and L up to 8, then, round by round, the neighbours of the candidates' codes: the codes one step
in one capacity away. The region of a code is K up to 8, r up to 64, u up to 12, b up to 16 and
the heights h of the table below.

1. Per code, every (K, r, u, b, h) with such a delta and within the bounds: the few-time
   signature signs in at most 2^27 compressions and stays below the explorer's 7,856 B under the
   smallest hypertree. Of the sets with the same height and size, the step drops those that
   another matches or beats in both signing and verification, within 1%.
2. Each set under each hypertree of its height. For each scheme and each w, a candidate stays if
   no other beats it in size, KeyGen, SigGen and rho, the SigVer per signature byte, with the
   average or the worst-case verification. SigGen and rho within 1% count as equal.

So each w has its own frontier, and the two steps together can be off by about 2% in SigGen and
rho.

| Budget | Codes | (code, K, r, u, b, h) looked at | Sets kept | h searched |
|---|---|---|---|---|
| 2^20 | 14,203 | 53.1 billion | 123,416 | 1 to 52 |
| 2^24 | 14,045 | 53.5 billion | 122,909 | 4 to 56 |
| 2^28 | 14,120 | 53.8 billion | 122,571 | 8 to 60 |
| 2^32 | 14,106 | 53.7 billion | 122,223 | 12 to 64 |
| 2^36 | 13,983 | 53.3 billion | 121,773 | 16 to 68 |
| 2^40 | 14,086 | 53.7 billion | 121,410 | 20 to 72 |
| 2^44 | 14,093 | 49.6 billion | 110,769 | 24 to 72 |
| 2^48 | 14,191 | 45.9 billion | 100,088 | 28 to 72 |
| 2^52 | 14,131 | 41.7 billion | 89,343 | 32 to 72 |
| 2^56 | 14,059 | 37.4 billion | 78,461 | 36 to 72 |
| 2^60 | 13,981 | 33.1 billion | 67,472 | 40 to 72 |

How many of the sets are candidates depends on the hypertree costs: `q<Q>_fts.json` has the
counts, per scheme. The range of h moves with the budget, 20 to 72 at 2^40, and stops at 72, the
largest height the [bgs-cc](https://github.com/nekomelisa/bgs-cc) implementation of the scheme
supports.

The local tables of the codes are cached in `bgs_cc/tables.sqlite`, not in git; they do not
depend on the budget, so the budgets share them. A further run of the script takes up the sets
and the codes done from `q<Q>_sets.csv` and `q<Q>_sets.json`, and searches one more round of
neighbours. The tracked files predate the centered address calculation for K > 1. To search
previously completed codes with that calculation, pass fresh paths for both `--sets` and `--out`.
The local tables can be reused.

## Where the files come from

The sets are those of step 1 as an earlier version of the script ran it on 24 November 2026
(2^40) and 26 November (the other budgets). That version took the coverage bound, the code
family, the solved threshold and the frontier of step 2 from bgs-cc (`bench/params.py`,
`bench/search.py`, commit 1fa4397). `scripts/bgs_cc_search.py` computes all of that itself, from
the paper, and was compared with the earlier version:

- Step 1 on 53 codes at 2^24, 2^40 and 2^56 gives the same 6.7 million sets with the same values,
  bit for bit, and the local tables of these codes agree in every entry used. Of the earlier
  version's sets at 2^40, it finds all 40,011 of 435 codes, with the same delta, size, signing and
  verification; the cover bits, stored on another machine, agree to 6e-14.
- Step 2 on the earlier version's sets gave seven of its eleven candidate files byte for byte,
  those of 2^36 to 2^60. In the other four the earlier version had the same sets and five
  candidates more, of 1.7 million in the eleven files. Each of the five was tied with a candidate
  that both versions list: the same w, size and KeyGen, and the same step of SigGen and rho. Of
  tied candidates one stands for all; the earlier version left the choice to an unstable sort,
  this one takes the first, so the candidates do not include the five.
- Whole runs of both versions on a small family of codes at 2^20, 2^28, 2^48 and 2^60 give the
  same sets and the same candidates, but for one such tie at 2^20.

Until 29 November the sets were kept in binary files outside git, and the candidates were in
git; step 2 was run again by hand on 28 November, when the cost of the hypertrees changed for
w = 32, 64 and 128 ([model.md](model.md#wots)). On 29 November the sets were written to
`q<Q>_sets.csv` as they were, with the cover bits rounded to 0.001. Read back, they are the same
sets in the same order, and the sizes and costs computed from them equal the stored ones bit for
bit. Step 2 on them gives the candidate files of 28 November byte for byte, with numpy 1.26 and
with numpy 2.

`tests/test_model.py` checks two codes at three budgets. Step 1 must reproduce each saved set's
delta and cover bits. A historical high-load K = 1 set may leave the frontier if its original
score still agrees and a newly eligible K > 1 set at the same height and size displaces it under
the search's signing and verification rules. The test also runs step 2
at the default budget and compares the result with the generated candidates, so candidates
generated under other hypertree costs do not pass.

## What the numbers rest on

- Sets outside the region were not considered, and some sets of the files sit on its edges.
- **The codes come from a local search that has not converged.** The files have the family and
  one round of neighbours. At 2^40, 1,177 of the 1,558 codes with sets come from that round.
  `q<Q>_fts.json` counts the neighbours of the candidates' codes that are not searched yet
  (`not_searched`, over 7,000 per budget) and the codes left out because their table is estimated
  to take over a minute (`too_slow`, about 129 per budget). In a trial at 2^40 with 603 of the
  unsearched codes, those around the smallest candidates, a third of the candidates then came
  from the new codes: the smallest W+C_BGS candidate within the report's bounds went from 4,160 B
  to 4,112 B, the smallest BGS one stayed at 4,644 B.
- `cover_bits` is a float evaluation with a margin of 0.002 bits. The rigorous checker of bgs-cc
  (`bench/params.py`, directed rounding) was run on the candidates of November, at 2^40 on 40 sets:
  six behind the smallest candidates, the eight lowest in cover bits among the small codes, six
  with K > 1 and 20 spread over the file. It accepts all of them, within 0.0005 bits of the file.
  At each of the other budgets it was run on ten sets, at that budget: the three lowest in cover
  bits among the small codes, two with K > 1 and five spread over the file. It accepts all 100,
  within 0.0005 bits.
- `model/model.py` evaluates the bound set by set: it reproduces the 128-bit rows of the paper's
  Table 6, and `tests/test_model.py` repeats it for a sample of the candidates of every budget.
  `scripts/bgs_cc_check.py [--budget Q | --budget all]` runs it over all sets of `q<Q>_sets.csv`
  (numpy, about an hour and a half on two cores for all budgets). On 29 November 2026 every one
  of the 1,180,435 sets of the eleven files, each at its own budget, was within 0.0005 bits of its
  `cover_bits`, the rounding of the file, and the lowest at 128.0020 bits. So the sets that a
  change of the hypertree costs turns into candidates have been through it already. The search
  and scalar evaluations now also share the centered load probabilities for the high-mean case
  ([model.md](model.md)).
- The bound is the coverage model of the paper, a preprint.
