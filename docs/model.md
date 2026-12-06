# Cost and security model

Sizes are in bytes (B) and costs in SHA-256 compressions (C); ρ is the SigVer per signature
byte, in C/B. The hash output is n = 16 bytes.
The Sage scripts compute the model in `model/costs.sage`, `model/bgs_cc.sage`,
`model/stateful.sage` and `model/security.sage`, the pages in `site/js/model.js`, and
`model/model.py` ports it to check both. The search grids and the fixed parameters are in
`parameters.json`.

## Hash calls

Hashing follows the FIPS 205 SHA-2 instantiation as the SHRINCS reference implementation runs it:
the block that holds PK.seed is compressed once per key and its state reused, so each call pays
only for the rest of its input. A tweakable hash over m values of n bytes takes

    Th(m) = ceil((176 + 128·m + 65) / 512)

compressions: a 22-byte compressed address, the values, and the SHA-256 padding (one bit and a
64-bit length). A chain step, a chain step with the WOTS+C counter, a tree node and a PRF call each
fit in one block, so `C_Th1 = C_Th1c = C_Th2 = C_PRF = 1`. Compressing the l chain ends of a WOTS
key into a leaf takes Th(l), and the k FORS roots Th(k).

For a 32-byte message and an empty context:

- H_msg is two nested SHA-256 calls of 2 compressions each. Its input starts with the randomizer R,
  so no state can be reused: `C_Hmsg = 4`.
- PRF_msg is HMAC-SHA-256, two SHA-256 calls of 3 and 2 compressions. Their first blocks, the fixed
  key pads, are reused like the PK.seed block: `C_PRFmsg = 3`.

## WOTS

A WOTS key has l1 = ceil(8n / log2 w) message chains. WOTS-TW, the variant in SLH-DSA, adds
l2 = floor(log_w(l1·(w − 1))) + 1 checksum chains (FIPS 205); WOTS+C has none and grinds a counter
instead. With l chains, a public key costs

    pk = l·PRF + l·(w − 1)·Th1 + Th(l)

The 8n message bits fill the digits from the left, log2 w bits each. Where log2 w does not divide
8n, the last digit holds the remaining 8n − (l1 − 1)·log2 w bits above p = l1·log2 w − 8n zero
bits, as `base_2b` of the SHRINCS specification pads it: it is a multiple of 2^p, at most w − 2^p.
For n = 16 that is the case for w = 32, 64 and 128, with p = 2, 4 and 5. For w = 2, 4, 16, 256 and
65536 every digit is uniform.

### WOTS-TW verification

A message digit m costs the verifier w − 1 − m chain steps, so the message chains take
l1·(w − 1) − S steps, with S the sum of the message digits: (w − 1)/2 each on average where the
digits are uniform. The checksum chains do not average that: the checksum C = l1·(w − 1) − S is
concentrated around its mean, so its leading base-w digit is almost always 0 or 1 and the verifier
walks most of that chain. With digit_sum(x) = x − (w − 1)·Σ_{j≥1} floor(x / w^j),

    E[steps] = l1·(w − 1) − E[S] + l2·(w − 1) − E[digit_sum(C)]
             = (w − 1)·(l2 + Σ_{j=1}^{l2−1} E[floor(C / w^j)])

where E[floor(C / w^j)] = Σ_{m≥1} P(C ≥ m·w^j) = Σ_{m≥1} P(S ≤ l1·(w − 1) − m·w^j). The strings of
n digits with sum at most t number Σ_i (−1)^i·C(n, i)·C(t − i·w + n, n). The messages with S ≤ t
are these strings for n = l1, or, with a padded last digit, the strings of l1 − 1 digits with sum
at most t − v, added up over its values v. The code evaluates this with exact integers and rounds
the total for all d layers of a signature once, to the nearest integer. For w = 16 the mean is
267.12 steps rather than the 262 of (w − 1)·l/2; for w = 256 it is 2415.03 rather than 2295.

The verifier walks the most when every message digit is 0. The checksum is then l1·(w − 1), so

    worst = l1·(w − 1) + l2·(w − 1) − digit_sum(l1·(w − 1))

Any other message saves at least as many steps on the message chains as it can cost on the
checksum chains.

The signer walks the part of each chain the verifier does not: l PRF calls and
l·(w − 1) − E[steps] chain steps.

### WOTS+C

The signer grinds a counter until the l = l1 digits of the 8n-bit digest sum to S_wn, which makes
verification cost the same for every message. The strings of l base-w digits with sum s number

    ν_l(s) = Σ_{j=0}^{l} (−1)^j·C(l, j)·C(s + l − j·w − 1, l − 1)

and ν of the 2^(8n) digests reach the target: ν = ν_l(S_wn) where every digit is uniform, and
ν_{l−1}(S_wn − v) added up over the values v of a padded last digit. Signing takes
ceil(2^(8n) / ν) attempts of `C_Th1c` on average, then l PRF calls and S_wn chain steps.
Verification takes l·(w − 1) − S_wn chain steps, one `C_Th1c` and Th(l).

`parameters.json` sets S_wn = ceil(((l − 1)·(w − 1) + w − 2^p)/2), the middle of the digit-sum
distribution, where ν is largest, as the specification does: 240 for w = 16, 2040 for w = 256,
and 402, 686 and 1191 for w = 32, 64 and 128. For w = 32 the middle is 401.5 and rounds up; ν is
the same at 401 and at 402.

SHRINCS stores the counter in 2 bytes: 2^16 counters miss the target sum with probability below
2^−126 for every w ≤ 256. w = 65536 needs about 137,000 attempts on average and keeps a 4-byte
counter.

## SLH-DSA

For (h, d, k, a, w), the hypertree has d layers of trees of height h′ = h/d. The pages and the
data call the scheme with such parameters SPX.

    size   = n·(1 + k·(a + 1) + h + d·l)
    tree   = 2^h′·pk + (2^h′ − 1)·Th2
    KeyGen = tree
    SigGen = FORS + H_msg + PRF_msg + d·tree − V − h′·Th2
    FORS   = k·2^a·(PRF + Th1) + k·(2^a − 1)·Th2 + Th(k)
    SigVer = H_msg + k·Th1 + k·a·Th2 + Th(k) + d WOTS-TW verifications + h·Th2

The size counts the randomizer, k FORS leaves with a authentication nodes each, the h nodes of the
hypertree authentication path and d WOTS signatures: 7,856 B for SLH-DSA-128s, (63, 7, 14, 12, 16).
KeyGen builds the top tree, and a signature rebuilds one tree per layer. In the top tree the
signer needs only the authentication path: the root is the public key, so it neither completes
the chains of its signing leaf, which would cost V, one mean
[WOTS-TW verification](#wots-tw-verification) including Th(l), nor hashes the h′ nodes above that
leaf. SigVer takes the mean of [WOTS-TW verification](#wots-tw-verification), SigVer worst its
worst case in every layer. A SHRINCS stateless signature adds a one-byte indicator.

### W+C, FORS+C and PORS+FP

W+C signs every layer with WOTS+C instead of WOTS-TW: a layer holds l = l1 chain values and a
4-byte counter, signing adds d counter searches, and verification costs the same for every
message; like SPX, SigGen subtracts the top layer's verification, now deterministic, and its
h′·Th2 path. W+C_F+C also replaces FORS with FORS+C, and W+C_P+FP with PORS+FP. Both grind the
message hash, each attempt costing H_msg + PRF_msg; the last attempt is the signature's message
hash.

- FORS+C grinds until the index in the last tree is 0, about 2^a attempts, and leaves that tree
  out: k − 1 trees in the signature, in signing and in verification.
- PORS+FP builds one tree of t = k·2^a leaves, t·(PRF + Th1) and t − 1 node hashes, opens k of
  its leaves and grinds until their Octopus authentication set has at most mmax nodes;
  `third_party/octopus_pmf.py` gives the expected attempts, and `site/js/octopus_pmf.js` ports
  it for the candidate of your own on the stateless page. mmax starts at (k − 1)·a − ceil(350/n)
  and grows by one, at most 19 times, until signing costs less than 1.11 times signing with
  FORS+C.

For FORS, FORS+C and PORS+FP in turn,

    size   = n·(1 + h + d·l) + 4·d + n·k·(a + 1),  n·(k − 1)·(a + 1)  or  n·(k + mmax)
    SigVer = H_msg + V + d·(((w − 1)·l − S_wn)·Th1 + Th1c + Th(l)) + h·Th2
    V      = k·Th1 + k·a·Th2 + Th(k),  (k − 1)·Th1 + (k − 1)·a·Th2 + Th(k − 1)  or  k·Th1 + mmax·Th2

### BGS-CC

BGS-CC is the few-time signature of Ren and Yu
([ePrint 2026/2502](https://eprint.iacr.org/2026/2502)), here in place of FORS. It has K
coordinates of B = 2^b buckets each. A bucket is r layers of trees of t = 2^L leaves, O = 2^u
trees in the first layer and t in the others, and a signature opens one leaf per layer: a leaf of
one layer commits to a tree of the next. The L + 1 values it sends per layer sit on hash chains
of capacities c = (c_0, …, c_L), at depths that sum to E. With N the number of depth vectors and
e = ceil(log2 N^(r·K)), the encoder reads

    blocks = ceil((32 + h + K·(b + u + r·L) + e) / (8·n))

blocks of n bytes per counter: a 32-bit value that must be below Δ, the h-bit address of the
instance and the choices of the K coordinates. For (K, L, r, b, u, c, E, Δ),

    size   = 4 + n·K·(b + u + r·(L + 1))
    owner  = t·(c_L + 3) + Σ_{j<L} 2^(j+1)·c_j − 1
    graph  = K·B·((O + (r − 1)·t)·owner + O) − 1
    search = ceil(2^e·(2^32 + (blocks − 1)·Δ) / (Δ·N^(r·K)))
    sign   = graph + search
    verify = blocks + K·(b + u + r·(E + Σ_{j<L} c_j + L + 1)) + K − 1

These are eqs. (15) to (19) of the paper; `owner` builds one tree of a layer. Every call hashes an
address with one or two values, or an encoder block of 41 bytes, so it takes one compression.
`search` is the mean number of encoder blocks until a counter passes, one per attempt and the
other blocks − 1 for the attempts below Δ, rounded up once. The message is hashed once; the
counter search does not repeat it.

BGS puts this signature under the hypertree of SPX, and W+C_BGS under that of W+C:

    size   = size above + n·(1 + h + d·l) [+ 4·d]
    SigGen = sign + H_msg + PRF_msg + d·tree [+ d counter searches] − the top layer's verification
    SigVer = verify + H_msg + d WOTS verifications + h·Th2

where the hypertree terms are those of [SLH-DSA](#slh-dsa) and of W+C. The
[bgs-cc](https://github.com/nekomelisa/bgs-cc) implementation of the scheme counts hash calls, not
compressions, and estimates a WOTS verification as l·w/2 calls, so its counts differ from these in
the hypertree part.

## FORS security

The stateless schemes are evaluated at q_s = 2^40 signatures. The explorer also offers the other
budgets of `parameters.json`, 2^20 to 2^60: at 2^q the grid's range of h, 40 to 50 at 2^40,
becomes q to q + 10, and the rest of the grid stays.

Each signature uses one of 2^h FORS instances, so the number r of signatures that land on a given
instance follows Binomial(q_s, 2^−h). After r signatures each of the k trees of t = 2^a leaves has
revealed up to r leaves, and a forger needs the leaf it must open revealed in every tree:

    P(forgery | r) = (1 − (1 − 1/t)^r)^k
    P(forgery)     = Σ_r C(q_s, r)·2^(−h·r)·(1 − 2^−h)^(q_s − r)·P(forgery | r)
    security       = −log2(max(2^(−8n), P(forgery)))

so 128 bits at most. Unlike the parameter script of the SPHINCS+ specification
(`reference/original-sphincs-parameter-search.sage`), this uses the exact forgery factor instead
of the bound (r/t)^k, and the maximum of the two attacks instead of their sum: a query cannot
serve both, since their tweaks differ.

PORS+FP signs with k distinct leaves of one tree of t = k·2^a leaves, so r signatures reveal at
most min(r·k, t) of them:

    P(forgery | r) = C(min(r·k, t), k) / C(t, k)

`model/security.sage` sums from r = 1 with 100-bit floats and stops past the mean once a term
falls below 2^−1250. The page sums in log2 to avoid underflow. Only r within 30·sqrt(λ + 1) + 30
of the mean λ = q_s / 2^h is summed: further out the binomial weight is below e^−450 of its peak.
That keeps the work at O(sqrt(λ)); when even that exceeds 2^16 terms, the sum takes every s-th
term and weights it by s. For the parameter grid λ ≤ 1, and every term from r = 1 is summed.

## BGS-CC security

`bgs_cc/` holds the parameter sets (h, K, L, r, b, u, c, E, Δ) the search kept, one file per
signature budget, and the candidates are generated from them: a set is searched for one budget,
and a budget without a search has no BGS-CC candidates. Their security is the coverage bound of
the paper, eq. (28) with the tail of eq. (31): the probability that one encoding attempt is
accepted and that earlier signatures already disclosed every value it must open. The search,
`scripts/bgs_cc_search.py`, sets Δ, with at most three set bits, so that the bound is at most
2^−128.002, and evaluates it in floats over its whole region at once. `model/model.py` evaluates
the bound set by set, for the paper's Table 6 and for a sample of the sets, and
`scripts/bgs_cc_check.py` does so for every set of a file. The two evaluations share the local
table of a code, eqs. (21) to (24), and the centered load probabilities described below.

For K > 1 each coordinate has its own bucket at the same address. When the mean address load
2^(Q − h) exceeds 32, a sum starting at zero and stopping at 160 can miss almost all its mass.
Where the address band and conditional bucket loads fit the computational limits, both evaluators
center the address sum at its binomial mode. For each address count they average over the bucket
load, add a bound on the omitted bucket mass, and then take the Kth power. They average those
powers over the address band and add its omitted tail once. Other ranges retain the previous
bound. These evaluations use floating-point arithmetic.

The stateless page evaluates the same bound for a BGS-CC candidate of your own, at the budget of
its slider (`site/js/model.js`, tested against `model/model.py`). It also notes when the counter
search of some signature would run through all 2^32 counters with probability above 2^−64, the
paper's eq. (20); the search keeps to that limit as well.

A candidate is a set under a hypertree of its height h: a d of the grid that divides h and a w of
the scheme, with size below 7,856 B. The w are 2, 4, 16 and 256 for BGS, 16 and 256 for W+C_BGS,
and for both 32, 64 and 128, which the page shows on request. The sets are too many for a grid, so
the pool is a frontier: the search keeps, for each scheme and each w, the candidates that no other
beats in size, KeyGen, SigGen and ρ, with the average or the worst-case verification. SigGen and ρ
count as equal within 1%. The chain capacities c come from a local search that has not converged,
so a longer search can still find slightly better candidates; [bgs_cc.md](bgs_cc.md) says what was
searched.

## Stateful schemes

Every stateful scheme uses the SHRINCS stateful signature layout, so sizes compare like for like:

    indicator (1 B) | R (16 B) | leaf index | per layer: [counter] + l·n chain values + h′·n auth path

The leaf index takes max(1, ceil(h / 8)) bytes in XMSS and XMSS-MT. In UXMSS it takes
ceil(min(depth, 64) / 8) bytes for a leaf at that depth: SHRINCS sizes the field by the depth of
the signing leaf.

### XMSS and XMSS-MT

d layers of trees of height h′ = h/d give 2^h signatures; XMSS is d = 1.

    KeyGen = 2^h′·pk + (2^h′ − 1)·Th2      the top tree
    SigVer = H_msg + d·(WOTS verification + h′·Th2)

A cached signer keeps a BDS traversal state for every layer (Buchmann, Dahmen and Schneider,
"Merkle Tree Traversal Revisited", PQCrypto 2008) and the WOTS signatures of the upper layers, so
it computes one WOTS signature and one BDS update per layer. K is 2 for even h′ and 3 for odd, the
smallest K ≥ 2 with h′ − K even. An update takes at most (h′ − K)/2 + 1 leaf computations and
floor(3·(h′ − K − 1)/2) + 1 node hashes; the long-run average is about one leaf computation lower.

    SigGen, cached = H_msg + PRF_msg + WOTS signature + d·(leaves·pk + hashes·Th2)
    State          = d·(h′ + floor(h′/2) + 2^K − K − 1 + (h′ − K) + (h′ − K − 1))·n + (d − 1)·l·n

The state counts what the SHRINCS signer caches hold: the authentication path, the keep nodes,
the retained nodes, one completed node per treehash instance and their stack of partial results,
plus the upper-layer WOTS signatures.

A cold signer keeps no state and rebuilds the d trees for every signature. In the top tree it needs
only the authentication path, so it skips the signing leaf and the h′ nodes on its path to the root:

    SigGen, cold = H_msg + PRF_msg + d·(tree + WOTS signature) − pk − h′·Th2

### UXMSS

The SHRINCS unbalanced tree has a spine of height hsf with hsf + 1 leaves. The q-th signature
(q = 1 is the first) carries min(q, hsf) authentication nodes, so each signature is one node longer
than the one before. hsf is the largest value for which the last signature stays below 5,712 B,
the size of the report's candidate 2, (45, 5, 8, 16, 16), and at most 255: SHRINCS encodes the tree
height in one byte.

    size(q) = 1 + 16 + index + counter + l·n + min(q, hsf)·n
    KeyGen  = (hsf + 1)·pk + hsf·Th2
    SigVer  = H_msg + WOTS verification + min(q, hsf)·Th2
    State   = (hsf + 1)·n

A cached signer keeps the hsf + 1 leaf public keys. Every authentication node is one of them,
except the sibling of the signing leaf on the spine, which it recombines from the cached leaves
below it with hsf − q node hashes (none for the last two signatures):

    SigGen, cached = H_msg + PRF_msg + WOTS signature + (hsf − min(q, hsf))·Th2

A cold signer first rebuilds the hsf other leaves. Its first signature, the most expensive, takes
SigGen, cached for q = 1, plus hsf·pk.

## Distance

The explorer and the stateful page rank the candidates within the bounds by the report's
metric-normalised weighted distance (Section 3, Metric-Normalized Weighted Distance). For each
metric i (size, KeyGen, SigGen, SigVer and ρ), X_i is the candidate's ratio to SLH-DSA-128s,
rescaled over the candidates within the bounds, and W_i is its weight:

    X̂_i = (X_i − min_i) / (max_i − min_i)      max_i = min_i + 1 if all X_i are equal
    d   = sqrt(Σ_i p_i·X̂_i²),                   p_i = W_i / Σ_j W_j

Because every X̂_i spans [0, 1], a weight sets its metric's share of the distance however loose the
bounds are. The explorer's worst-case mode uses the worst-case SigVer and ρ; on the stateful page
SigGen follows the signer mode.

## Schnorr reference

ρ ÷ Schnorr divides ρ by the compressions per byte of a BIP340 Schnorr verification with
libsecp256k1 for a 64-byte signature, read from `results/kappa.json` of
[bip340-vs-sha256](https://github.com/mjthatch/bip340-vs-sha256) when a page loads. If that fails,
the pages use 1.98 C/B.
