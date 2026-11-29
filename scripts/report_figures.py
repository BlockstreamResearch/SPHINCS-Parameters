#!/usr/bin/env python3
"""Draws the figures of the report into build/figures/, from the two sweep CSVs of make sweeps.

    python3 scripts/report_figures.py

Needs matplotlib and numpy. Every metric of a candidate is taken as its ratio to SLH-DSA-128s,
the STANDARD row of a CSV: size, KeyGen, SigGen, SigVer and rho. The figures:

- concentric_diagram: how many candidates of the size-capped sweep have every ratio within X,
  for the smallest such X and for RINGS.
- scatter_plot: a made-up example of two bounds and the candidate nearest the origin.
- sieve_step1 to sieve_step6: the candidates of the unbound sweep, placed at random, and those
  left after each bound of SIEVE in turn. sieve_step7_distance_1 and _2: the ones left at the
  end, coloured by their weighted distance to the origin, for two sets of weights.
- comparison_* and ideal_candidate_*: the same view of the candidates within other bounds, with
  the distance as it is or with every ratio rescaled to 0..1 over those candidates.
"""
import csv
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.patches as patches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, 'build')
OUT = os.path.join(BUILD, 'figures')

METRICS = ('size', 'keygen_C', 'sign_C', 'verify_C', 'c_per_byte')    # as bounds and weights go
SIEVE = (0.85, 1.5, 2.0, 0.8, 1.0)             # the example bounds of the report's sieve
RINGS = (0.9, 1.0, 2.0, 5.0, 10.0, 15.0)       # the X of the concentric diagram, after the smallest
DARK = '.15'                                   # text and axes
STYLE = {                                      # of the cards and the scatter plot
    'text.color': DARK, 'axes.labelcolor': DARK, 'xtick.color': DARK, 'ytick.color': DARK,
    'font.size': 9.6, 'xtick.labelsize': 8.8, 'ytick.labelsize': 8.8,
    'axes.linewidth': 1.0, 'axes.axisbelow': True, 'grid.color': '.8',
    'patch.linewidth': 0.8, 'patch.edgecolor': 'w', 'patch.force_edgecolor': True,
    'xtick.bottom': False, 'ytick.left': False,
    'xtick.major.size': 4.8, 'ytick.major.size': 4.8, 'ytick.major.width': 1.0,
}
CARDS = dict(STYLE, **{'axes.edgecolor': DARK})
GRID = dict(STYLE, **{'axes.edgecolor': '.8', 'axes.grid': True})
# (colour, name) of the card of each stage of the sieve
STAGES = (('white', 'Security'), ('#a0c4ff', 'Size Sieve'), ('#bdb2ff', 'KeyGen Sieve'),
          ('#ffadad', 'SigGen Sieve'), ('#b9fbc0', 'SigVer Sieve'), ('#ffd6a5', 'ρ Sieve'),
          ('#e2e2e2', 'Dist Sieve'))


def load(name):
    """The candidates of a sweep CSV: their ratios to the STANDARD row, one column per metric,
    and their (h, d, k, a, w)."""
    with open(os.path.join(BUILD, name), newline='') as fh:
        rows = list(csv.DictReader(fh))
    standard = next(r for r in rows if r['label'] == 'STANDARD')
    rows = [r for r in rows if r['label'] != 'STANDARD']
    ratios = np.array([[float(r[m]) / float(standard[m]) for m in METRICS] for r in rows])
    return ratios, [tuple(int(float(r[x])) for x in 'hdkaw') for r in rows]


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name), dpi=300, bbox_inches='tight')
    plt.close(fig)
    print('wrote', os.path.relpath(os.path.join(OUT, name), ROOT))


def survivors(ratios, bounds):
    """The candidates left after each bound in turn: before any, then after one to five."""
    alive = np.ones(len(ratios), bool)
    left = [np.flatnonzero(alive)]
    for column, bound in enumerate(bounds):
        alive &= ratios[:, column] <= bound
        left.append(np.flatnonzero(alive))
    return left


def distances(ratios, weights, rescale=False):
    """The weighted distance of each candidate to the origin; with rescale, every ratio is
    first mapped to 0..1 over these candidates."""
    w = np.array(weights, float) / sum(weights)
    if rescale:
        low, high = ratios.min(axis=0), ratios.max(axis=0)
        ratios = (ratios - low) / np.where(high > low, high - low, 1.0)
    return np.sqrt((w * ratios**2).sum(axis=1))


def cards(name, stage, points, shown, title, skip=None, dist=None, labels=None):
    """One figure of the sieve: the cards of the stages up to `stage`, stacked, and on the
    top one the candidates `shown`. Before the last stage they are plain dots, without the
    candidate `skip`; at the last they are coloured by `dist`, the nearest is drawn larger,
    and `labels` names them."""
    left, bottom, step, side, pad = 15, 10, 3, 120, 1.1
    with plt.rc_context(CARDS):
        fig, ax = plt.subplots(figsize=(10, 10))
        ax.set_aspect('equal')
        if stage == 0:
            ax.add_patch(patches.Rectangle((left, bottom), side, side, facecolor='white',
                                           edgecolor='black', linewidth=1.5, zorder=1))
        for s in range(1, stage + 1):
            shift, top = -step * (stage - s), s == stage
            ax.add_patch(patches.Rectangle(
                (left + shift, bottom + shift), side, side, facecolor=STAGES[s][0], alpha=0.95,
                edgecolor='black' if top else 'gray', linewidth=2.5 if top else 1.0, zorder=s + 1))
            if not top:
                ax.text(left + shift + 1, bottom + shift + side - 3, STAGES[s][1], ha='left',
                        va='top', fontsize=9, fontweight='bold', rotation=90, color='gray',
                        alpha=0.9, zorder=s + 2)
        ax.text(left, bottom + side + 1.5, title, ha='left', va='bottom', fontsize=12,
                fontweight='bold', color='#2c3e50', zorder=20)

        at = points / 100 * (side - 2 * pad) + (left + pad, bottom + pad)
        dot = dict(marker='o', edgecolor='black', alpha=0.9, zorder=12)
        if dist is None:
            plain = shown[shown != skip]
            ax.scatter(at[plain, 0], at[plain, 1], color='#5cb85c', s=45, linewidth=0.8,
                       label=f'Passed ({len(shown)})', **dot)
            ax.legend(loc='lower center', fontsize=14, frameon=True, shadow=True,
                      bbox_to_anchor=(0.5, 0.05), ncol=4, markerscale=1.5)
        else:
            sc = ax.scatter(at[shown, 0], at[shown, 1], c=dist, cmap='coolwarm', s=45,
                            linewidth=0.8, **dot)
            bar = fig.colorbar(sc, ax=ax, fraction=0.046, pad=0.04)
            bar.set_label('Weighted Distance', rotation=270, labelpad=20, fontweight='bold')
            best = np.argmin(dist)
            ax.scatter(*at[shown[best]], color=sc.to_rgba(dist[best]), marker='o', s=215,
                       edgecolor='black', linewidth=2.0, zorder=15)
            for i in shown if labels else ():
                ax.annotate('(%d,%d,%d,%d,%d)' % labels[i], xy=at[i], xytext=at[i] + 4,
                            fontsize=11, fontweight='bold', color='#2c3e50', zorder=16,
                            arrowprops=dict(arrowstyle='-', color='#2c3e50', lw=0.8))
        ax.set_xlim(left - step * 6 - 5, left + side + 5)
        ax.set_ylim(bottom - step * 6 - 5, bottom + side + 5)
        ax.axis('off')
        fig.tight_layout()
        save(fig, name)


def concentric(name, ratios):
    """One disc per X, the largest first: the candidates with every ratio within X."""
    worst = np.round(ratios.max(axis=1), 4)
    least = worst.min()
    bounds = (least,) + RINGS
    counts = [int((worst <= x).sum()) for x in bounds]
    palette = ['#fff7bc', '#fee391', '#fec44f', '#fe9929', '#ec7014', '#cc4c02', '#8c2d04']
    radii = [0.45 * (i + 1) / len(bounds) for i in range(len(bounds))]
    fig, ax = plt.subplots(figsize=(12, 10))
    ax.set_aspect('equal')
    for i in reversed(range(len(bounds))):
        depth = len(bounds) - 1 - i
        ax.add_patch(patches.Circle((0.5, 0.5), radii[i], facecolor=palette[depth % len(palette)],
                                    edgecolor='white', linewidth=2.5, zorder=depth + 1))
        x = '%.4fx' % least if i == 0 else '%sx' % bounds[i]
        new = counts[i] - (counts[i - 1] if i else 0)
        to_x = 0.64 if i == 0 else 0.64 + (radii[i] + radii[i - 1]) / 6
        y = 0.525 if i == 0 else 0.5 + (radii[i] + radii[i - 1]) / 2.05
        ax.annotate(f'{x} Cap | Total: {counts[i]} candidates (+{new} new)', xy=(0.51, y),
                    xytext=(to_x, y), arrowprops=dict(arrowstyle='->', color='black', lw=1.5),
                    ha='left', va='center', color='black', fontsize=11, fontweight='bold',
                    zorder=10)
    ax.set_xlim(0, 1.35)
    ax.set_ylim(0, 1)
    ax.axis('off')
    save(fig, name)


def concept(name):
    """The made-up example: random candidates over size and SigGen, the two bounds, and an
    arrow from the origin to the nearest candidate within both."""
    bound_x, bound_y, edge = 3.0, 2.0, 5.5
    rng = np.random.RandomState(42)
    xs = np.concatenate([rng.uniform(0.4, 0.95, 15), np.zeros(180)])
    ys = np.concatenate([rng.uniform(0.4, 0.95, 15), np.zeros(180)])
    xs[15:] = rng.uniform(0.3, edge - 0.2, 180)
    ys[15:] = rng.uniform(0.3, edge - 0.2, 180)
    for i in range(len(xs)):                   # keeps the points above a frontier, off the origin
        frontier = 1.0 / (xs[i] + 0.1) + 0.15
        if not (xs[i] <= 1.0 and ys[i] <= 1.0) and ys[i] < frontier:
            ys[i] = frontier + rng.uniform(0.1, 0.3)
    within = (xs <= bound_x) & (ys <= bound_y)
    with plt.rc_context(GRID):
        fig, ax = plt.subplots(figsize=(10, 8))
        for corner, width, height in (((0, bound_y), bound_x, edge - bound_y),
                                      ((bound_x, 0), edge - bound_x, bound_y)):
            ax.add_patch(patches.Rectangle(corner, width, height, facecolor='#ffecb3', alpha=0.5,
                                           zorder=1))
        ax.add_patch(patches.Rectangle((0, 0), bound_x, bound_y, facecolor='#d4edda',
                                       edgecolor=None, linewidth=2.5, alpha=0.6, zorder=2))
        ax.axvline(x=bound_x, color='black', linestyle='--', linewidth=1.5, zorder=3)
        ax.axhline(y=bound_y, color='black', linestyle='--', linewidth=1.5, zorder=3)
        ax.add_patch(patches.Rectangle((0, 0), 1.0, 1.0, fill=False, edgecolor='gray',
                                       linestyle=':', linewidth=1.5, zorder=1))
        dot = dict(edgecolor='white', s=70, linewidth=1.0, zorder=4)
        ax.scatter(xs[~within], ys[~within], alpha=0.4, color='#d9534f',
                   label='Invalid Candidates', **dot)
        ax.scatter(xs[within], ys[within], alpha=0.9, color='#0275d8',
                   label='Valid Candidates (Acceptable)', **dot)
        ax.scatter(1.0, 1.0, color='#f0ad4e', marker='*', s=250, edgecolor='black', linewidth=1.5,
                   zorder=5, label='Standard Anchor (1.0x)')
        nearest = np.flatnonzero(within)[np.argmin(np.hypot(xs[within], ys[within]))]
        ax.annotate('', xy=(xs[nearest], ys[nearest]), xytext=(0, 0), zorder=6,
                    arrowprops=dict(facecolor='black', edgecolor='black', width=1.5, headwidth=8,
                                    shrink=0.0))
        ax.scatter(xs[nearest], ys[nearest], color='#5cb85c', s=100, edgecolor='black',
                   linewidth=1.5, zorder=7, label='Optimal Point (Closest to Origin)')
        ax.set_title('Size vs SigGen\n(Showing Vector to Globally Optimal Candidate)', fontsize=14,
                     pad=15)
        ax.set_xlabel(r' Size ($X \cdot$ Std)', fontsize=12, fontweight='bold')
        ax.set_ylabel(r' SigGen ($X \cdot$ Std)', fontsize=12, fontweight='bold')
        ax.set_xlim(0, edge)
        ax.set_ylim(0, edge)
        ax.legend(loc='upper right', fontsize=11, frameon=True, shadow=True)
        fig.tight_layout()
        save(fig, name)


def main():
    capped, _ = load('all_size_capped_candidates.csv')
    concentric('concentric_diagram.png', capped)
    concept('scatter_plot.png')

    ratios, params = load('all_unbound_candidates.csv')
    points = np.random.RandomState(42).rand(len(ratios), 2) * 100
    minimax = int(np.argmin(ratios.max(axis=1)))     # the candidate the plain stages leave out

    left = survivors(ratios, SIEVE)
    files = ('sieve_step1_initial', 'sieve_step2_size', 'sieve_step3_keygen', 'sieve_step4_siggen',
             'sieve_step5_verify', 'sieve_step6_rho')
    for stage, (file, shown) in enumerate(zip(files, left)):
        title = 'Initial Data' if stage == 0 else STAGES[stage][1]
        cards(file + '.png', stage, points, shown, title, skip=minimax)
    for suffix, weights in (('_1', (1, 1, 1, 1, 1)), ('_2', (5, 1, 1.5, 2, 1))):
        cards(f'sieve_step7_distance{suffix}.png', 6, points, left[-1],
              'Distance to Ideal Origin (0,0,0,0,0)', dist=distances(ratios[left[-1]], weights))

    # (file, bounds, weights, rescale, names on the candidates)
    for file, bounds, weights, rescale, named in (
            ('comparison_regular', (0.75, 5, 5, 1.5, 1), (5, 1.5, 1.5, 2, 1), False, False),
            ('comparison_normalized', (0.75, 5, 5, 1.5, 1), (5, 1.5, 1.5, 2, 1), True, False),
            ('ideal_candidate_balanced', (0.74, 2, 2, 0.8, 1), (5, 1, 1, 2, 1), False, True),
            ('ideal_candidate_best', (0.74, 2, 2, 0.8, 1), (5, 1, 1, 2, 1), True, True)):
        shown = survivors(ratios, bounds)[-1]
        title = ('Metric-Normalized' if rescale else 'Regular') + ' Weighted Distance'
        cards(file + '.png', 6, points, shown, title,
              dist=distances(ratios[shown], weights, rescale), labels=params if named else None)


if __name__ == '__main__':
    main()
