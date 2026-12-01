"""
XMSS, XMSS-MT and UXMSS, the SHRINCS stateful tree, with WOTS-TW and WOTS+C:
sizes in bytes, costs in SHA-256 compressions and signer state (docs/model.md,
Stateful schemes). scripts/export_site_data.sage loads this file and evaluates
it over the stateful grid of parameters.json.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # see model/costs.sage
os.environ['COSTS_SAGE_NO_MAIN'] = '1'   # its functions, without its CLI
load(os.path.join(ROOT, "model", "costs.sage"))


N        = hashbytes
R_SIZE   = randomness_size
IND_SIZE = 1   # SHRINCS indicator byte: the leaf height on the stateful path

OTS_TW = "tw"
OTS_WC = "wc"

HSF_MAX = PARAMETERS['stateful']['hsf_max']


def counter_bytes(w):
    """Bytes of the WOTS+C counter: 2 as in SHRINCS, 4 for w = 65536
    (docs/model.md, WOTS+C)."""
    return 2 if w <= 256 else 4


def idx_bytes(h):
    """Bytes of the leaf index in XMSS and XMSS-MT of total height h."""
    return max(1, int(ceil(h / 8)))


# WOTS

def wots_l(w, ots_type):
    """Number of WOTS chains: l1 for WOTS+C, l1 + l2 for WOTS-TW."""
    l1, l2 = wots_lengths(w)
    return int(l1) if ots_type == OTS_WC else int(l1 + l2)


def wots_pk_C(w, ots_type):
    """Compressions to compute one WOTS public key."""
    l = wots_l(w, ots_type)
    return l * C_PRF + l * (w - 1) * C_Th1 + compute_Th(l)


def wots_tw_verify_steps(w, count=1):
    """Mean chain steps to verify count WOTS-TW signatures, rounded once."""
    l1, l2 = wots_lengths(w)
    return int(compute_wots_tw_mean_steps(l1, l2, w, count))


def wots_tw_sign_steps(w):
    """Mean chain steps to produce one WOTS-TW signature: the part of each
    chain the verifier does not walk."""
    return wots_l(w, OTS_TW) * (w - 1) - wots_tw_verify_steps(w)


def wots_sign_C(w, swn, ots_type):
    """Mean compressions to produce one WOTS signature."""
    l = wots_l(w, ots_type)
    if ots_type == OTS_WC:
        search = int(compute_wots_c_search(l, swn, w))
        return search * C_Th1c + l * C_PRF + swn * C_Th1
    return l * C_PRF + wots_tw_sign_steps(w) * C_Th1


def wots_verify_C(w, swn, ots_type, worst_case=False, count=1):
    """Compressions to verify count WOTS signatures: the chain steps, the
    public-key compression and, for WOTS+C, the counter hash."""
    l   = wots_l(w, ots_type)
    Thl = compute_Th(l)

    if ots_type == OTS_WC:
        return count * (((w - 1) * l - swn) * C_Th1 + C_Th1c + Thl)

    if worst_case:
        l1, l2 = wots_lengths(w)
        return count * (compute_wots_tw_worst_steps(l1, l2, w) * C_Th1 + Thl)

    return wots_tw_verify_steps(w, count) * C_Th1 + count * Thl


# XMSS and XMSS-MT: d layers of trees of height h' = h/d, XMSS is d = 1.
# BDS bounds and state: docs/model.md, XMSS and XMSS-MT.

def bds_k(h_prime):
    """Smallest BDS parameter K for a tree of height h_prime."""
    if h_prime < 2:
        return h_prime
    return 2 if h_prime % 2 == 0 else 3


def bds_leaves(h_prime):
    """Leaf computations per BDS update, at most."""
    return (h_prime - bds_k(h_prime)) // 2 + 1


def bds_hashes(h_prime):
    """Node hashes per BDS update, at most."""
    return (3 * max(0, h_prime - bds_k(h_prime) - 1)) // 2 + 1


def bds_state_nodes(h_prime):
    """Nodes a BDS signer stores, at most: authentication path, keep, retain,
    and the treehash instances with their stacks."""
    k = bds_k(h_prime)
    return (h_prime + h_prime // 2 + (2**k - k - 1)
            + max(0, h_prime - k) + max(0, h_prime - k - 1))


def tree_size_per_layer(h_prime, w, ots_type):
    l   = wots_l(w, ots_type)
    ctr = counter_bytes(w) if ots_type == OTS_WC else 0
    return h_prime * N + l * N + ctr


def tree_keygen_C(h_prime, w, ots_type):
    pk = wots_pk_C(w, ots_type)
    sz = 2**h_prime
    return sz * pk + (sz - 1) * C_Th2


def tree_verify_C(h_prime, w, swn, ots_type, worst_case=False, count=1):
    return (wots_verify_C(w, swn, ots_type, worst_case, count)
            + count * h_prime * C_Th2)


def xmssmt_size_h(h, d, w, ots_type):
    h_prime = h // d
    return (IND_SIZE + R_SIZE + idx_bytes(h)
            + d * tree_size_per_layer(h_prime, w, ots_type))


def xmssmt_keygen_C_h(h, d, w, ots_type):
    h_prime = h // d
    return int(tree_keygen_C(h_prime, w, ots_type))


def xmssmt_sign_bds_C_h(h, d, w, swn, ots_type):
    """Cached signer: one BDS update per layer and signature, at most."""
    h_prime = h // d
    pk      = wots_pk_C(w, ots_type)
    c_sg    = wots_sign_C(w, swn, ots_type)

    return float(C_Hmsg + C_PRFmsg + c_sg
                 + d * (bds_leaves(h_prime) * pk + bds_hashes(h_prime) * C_Th2))


def xmssmt_sign_cold_C_h(h, d, w, swn, ots_type):
    """Cold signer: rebuilds the d trees for every signature. In the top tree
    it needs only the authentication path, so it skips the signing leaf and
    the h' nodes above it."""
    h_prime = h // d
    return int(C_Hmsg + C_PRFmsg +
               d * (int(tree_keygen_C(h_prime, w, ots_type)) +
                    wots_sign_C(w, swn, ots_type))
               - wots_pk_C(w, ots_type) - h_prime * C_Th2)


def xmssmt_state_bytes(h, d, w, ots_type):
    """Cached-signer state: the BDS state of every layer and the WOTS
    signatures of the upper layers."""
    h_prime = h // d
    l = wots_l(w, ots_type)
    return int(d * bds_state_nodes(h_prime) * N + (d - 1) * l * N)


def xmssmt_verify_C_h(h, d, w, swn, ots_type, worst_case=False):
    h_prime = h // d
    return float(C_Hmsg + tree_verify_C(h_prime, w, swn, ots_type, worst_case, d))


# UXMSS: a spine of height hsf with hsf + 1 leaves (docs/model.md, UXMSS)

def _uxmss_idx_bytes(depth):
    """Bytes of the leaf index, ceil(min(depth, 64) / 8): SHRINCS sizes the
    field by the depth of the signing leaf, although an unbalanced-tree
    index is only ever 0 or 1."""
    return max(1, (min(int(depth), 64) + 7) // 8)


def uxmss_size(q, hsf, w, ots_type):
    """Size of the q-th UXMSS signature (q = 1 is the first)."""
    l     = wots_l(w, ots_type)
    ctr   = counter_bytes(w) if ots_type == OTS_WC else 0
    depth = min(q, hsf)
    return IND_SIZE + R_SIZE + _uxmss_idx_bytes(depth) + ctr + l * N + depth * N


def find_max_hsf(w, ots_type, target_size):
    """Largest hsf up to HSF_MAX whose last signature is below target_size."""
    for hsf in range(HSF_MAX, 0, -1):
        if uxmss_size(hsf, hsf, w, ots_type) < target_size:
            return hsf
    return 0


def uxmss_keygen_C(hsf, w, ots_type):
    return float((hsf + 1) * wots_pk_C(w, ots_type) + hsf * C_Th2)


def uxmss_sign_C(q, hsf, w, swn, ots_type):
    """Cached signer, q-th signature. It keeps the hsf + 1 leaf public keys;
    the spine sibling of the signing leaf takes hsf - q node hashes."""
    return float(C_Hmsg + C_PRFmsg + wots_sign_C(w, swn, ots_type)
                 + (hsf - min(q, hsf)) * C_Th2)


def uxmss_sign_cold_C(hsf, w, swn, ots_type):
    """Cold signer, first signature (the most expensive): the hsf other
    leaves, then as the cached signer."""
    return float(uxmss_sign_C(1, hsf, w, swn, ots_type)
                 + hsf * wots_pk_C(w, ots_type))


def uxmss_state_bytes(hsf):
    """Cached-signer state: the hsf + 1 leaf public keys."""
    return int((hsf + 1) * N)


def uxmss_verify_C(q, hsf, w, swn, ots_type, worst_case=False):
    return float(C_Hmsg + wots_verify_C(w, swn, ots_type, worst_case) + min(q, hsf) * C_Th2)
