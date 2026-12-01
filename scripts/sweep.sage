#!/usr/bin/env sage
"""
Sweeps the stateless grid of parameters.json for one scheme and writes the
parameter sets that reach the security target and pass the filters to a CSV,
SLH-DSA-128s first as STANDARD. make sweeps runs it twice, for
build/all_size_capped_candidates.csv and build/all_unbound_candidates.csv.

  sage scripts/sweep.sage --out FILE.csv [--ots wots-tw|wots+c]
                          [--fts fors|fors+c|pors+fp] [filters]
  sage scripts/sweep.sage --help
"""
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # see model/costs.sage
os.environ['COSTS_SAGE_NO_MAIN'] = '1'   # its functions, without its CLI
load(os.path.join(ROOT, "model", "costs.sage"))

GRID = PARAMETERS['stateless']['grid']

USAGE = """usage: sage scripts/sweep.sage --out FILE.csv [options]

  --out FILE.csv               where the parameter sets go
  --ots wots-tw|wots+c         the one-time signature (default wots-tw); wots+c
                               sweeps the w of wc_w with their S_wn
  --fts fors|fors+c|pors+fp    the few-time signature (default fors); wots-tw
                               goes with fors only
  --h N1,N2,...                hypertree heights (default: the grid)
  --d N1,N2,...                layers (default: the grid); d must divide h
  --max-size BYTES             keep sizes below BYTES (default: the grid's max_size)
  --max-keygen-ratio X         keep KeyGen up to X times that of SLH-DSA-128s
  --max-sign-ratio X           the same for SigGen
  --max-verify-ratio X         the same for SigVer
  --max-c-per-byte X           keep SigVer compressions per byte up to X
  --max-cpb-ratio X            keep them up to X times those of SLH-DSA-128s

The filters other than the size have no limit by default.
"""


def _parse_int_list(s):
    return [int(x) for x in s.split(",") if x.strip()]

def _parse_args(argv):
    out = None
    ots = "wots-tw"
    fts = "fors"
    max_size = GRID['max_size']
    kg_ratio = float('inf')
    sg_ratio = float('inf')
    sv_ratio = float('inf')
    cpb_max  = float('inf')
    cpb_ratio = float('inf')
    h_values = list(range(GRID['h'][0], GRID['h'][1] + 1))
    d_values = list(range(GRID['d'][0], GRID['d'][1] + 1))
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--out" and i + 1 < len(argv):
            out = argv[i + 1]
            i += 2
        elif a == "--ots" and i + 1 < len(argv):
            ots = argv[i + 1].lower()
            i += 2
        elif a == "--fts" and i + 1 < len(argv):
            fts = argv[i + 1].lower()
            i += 2
        elif a == "--max-size" and i + 1 < len(argv):
            max_size = int(argv[i + 1])
            i += 2
        elif a == "--max-keygen-ratio" and i + 1 < len(argv):
            kg_ratio = float(argv[i + 1])
            i += 2
        elif a == "--max-sign-ratio" and i + 1 < len(argv):
            sg_ratio = float(argv[i + 1])
            i += 2
        elif a == "--max-verify-ratio" and i + 1 < len(argv):
            sv_ratio = float(argv[i + 1])
            i += 2
        elif a == "--max-c-per-byte" and i + 1 < len(argv):
            cpb_max = float(argv[i + 1])
            i += 2
        elif a == "--max-cpb-ratio" and i + 1 < len(argv):
            cpb_ratio = float(argv[i + 1])
            i += 2
        elif a == "--h" and i + 1 < len(argv):
            h_values = _parse_int_list(argv[i + 1])
            i += 2
        elif a == "--d" and i + 1 < len(argv):
            d_values = _parse_int_list(argv[i + 1])
            i += 2
        elif a == "--help":
            print(USAGE)
            # int(): sys.exit takes a Sage Integer for a message and exits with 1
            sys.exit(int(0))
        else:
            print("Unknown argument: {}".format(a), file=sys.stderr)
            print("Use --help for usage.", file=sys.stderr)
            sys.exit(int(2))
    if out is None:
        print("--out FILE.csv is missing. Use --help for usage.", file=sys.stderr)
        sys.exit(int(2))
    return (out, ots, fts, max_size, kg_ratio, sg_ratio, sv_ratio, cpb_max, cpb_ratio,
            h_values, d_values)

(OUT, OTS, FTS, MAX_SIZE,
 MAX_KEYGEN_RATIO, MAX_SIGN_RATIO, MAX_VERIFY_RATIO,
 MAX_C_PER_BYTE, MAX_CPB_RATIO, H_VALUES, D_VALUES) = _parse_args(sys.argv)

SCHEME_MAP = {
    ("wots-tw", "fors"):    "SPX",
    ("wots+c",  "fors"):    "W+C",
    ("wots+c",  "fors+c"):  "W+C_F+C",
    ("wots+c",  "pors+fp"): "W+C_P+FP",
}
if (OTS, FTS) not in SCHEME_MAP:
    print("Unsupported (ots, fts) combination: ({}, {})".format(OTS, FTS), file=sys.stderr)
    print("Supported:", list(SCHEME_MAP.keys()), file=sys.stderr)
    sys.exit(int(2))
SCHEME = SCHEME_MAP[(OTS, FTS)]

if OTS == "wots-tw":
    W_SWN_PAIRS = [(w, 0) for w in GRID['w']]
else:  # wots+c
    W_SWN_PAIRS = [(w, SWN[w]) for w in PARAMETERS['stateless']['wc_w']]

# Every scheme is compared with SLH-DSA-128s
STD_SCHEME = "SPX"
STD_SWN    = 0

K_RANGE  = range(GRID['k'][0], GRID['k'][1] + 1)
A_RANGE  = range(GRID['a'][0], GRID['a'][1] + 1)

FIELDS = [
    'label', 'h', 'd', 'h_prime', 'k', 'a', 'w', 'l',
    'swn', 'mmax', 'security', 'size', 'keygen_C',
    'sign_C', 'verify_C', 'verify_worst_C', 'c_per_byte', 'c_per_byte_worst'
]


def csv_row(q_s_log2, r):
    """The CSV fields of an evaluate() result."""
    return {
        'q_s_log2': int(q_s_log2),
        'h':        int(r['h']),
        'd':        int(r['d']),
        'h_prime':  int(r['h'] // r['d']),
        'k':        int(r['k']),
        'a':        int(r['a']),
        'w':        int(r['w']),
        'l':        int(r['l']),
        'swn':      int(r['swn']),
        'mmax':     int(r['mmax']),
        'security': float(r['security']),
        'size':     int(r['size']),
        'keygen_C': float(r['keygen']),
        'sign_C':   float(r['sign']),
        'verify_C': float(r['verify']),
        'verify_worst_C': float(r['verify_worst']),
        'c_per_byte': float(r['verify']) / float(r['size']),
        'c_per_byte_worst': float(r['verify_worst']) / float(r['size']),
        'label':    '',
    }


B = PARAMETERS['baseline']
std = evaluate(B['q_s_log2'], B['h'], B['d'], B['k'], B['a'], B['w'], STD_SWN, STD_SCHEME)
if std is None:
    print("ERROR: failed to compute standard baseline.", file=sys.stderr)
    sys.exit(int(1))
std = csv_row(B['q_s_log2'], std)
std['label'] = 'STANDARD'

KEYGEN_LIMIT = std['keygen_C'] * MAX_KEYGEN_RATIO
SIGN_LIMIT   = std['sign_C']   * MAX_SIGN_RATIO
VERIFY_LIMIT = std['verify_C'] * MAX_VERIFY_RATIO
CPB_LIMIT    = min(MAX_C_PER_BYTE, std['c_per_byte'] * MAX_CPB_RATIO)


def passes(r):
    """The filters on a parameter set that reaches the security target."""
    return (r['size'] < MAX_SIZE and r['keygen_C'] <= KEYGEN_LIMIT and r['sign_C'] <= SIGN_LIMIT
            and r['verify_C'] <= VERIFY_LIMIT and r['c_per_byte'] <= CPB_LIMIT)


def label_for(w, swn):
    if OTS == "wots-tw":
        return "w={}".format(w)
    return "w={},swn={}".format(w, swn)


rows, considered = [std], 0
for (w, swn, h, d, k, a), r in sweep(SCHEME, W_SWN_PAIRS, H_VALUES, D_VALUES,
                                      K_RANGE, A_RANGE, GRID['q_s_log2']):
    considered += 1
    if r is None:
        continue
    r = csv_row(GRID['q_s_log2'], r)
    if passes(r):
        r['label'] = label_for(w, swn)
        rows.append(r)

rows.sort(key=lambda x: x['size'])

with open(OUT, 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=FIELDS)
    writer.writeheader()
    for r in rows:
        writer.writerow({field: r[field] for field in FIELDS})

print("{}: SLH-DSA-128s and {} of the {} parameter sets of {}".format(
    OUT, len(rows) - 1, considered, SCHEME))
