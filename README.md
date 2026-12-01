# SPHINCS-Parameters

The model, the parameter searches and the report behind the parameters of SHRINCS. The model gives the size, the costs and the security of SLH-DSA, of its variants with WOTS+C, FORS+C, PORS+FP and BGS-CC, and of the stateful schemes XMSS, XMSS-MT and UXMSS. The searches sweep their parameters, and the explorer compares the candidates with SLH-DSA-128s.

- Site: [Explorer](https://blockstreamresearch.github.io/SPHINCS-Parameters/site/)
- Report: [report.pdf](https://blockstreamresearch.github.io/SPHINCS-Parameters/site/report.pdf), from [document/](document/)
- Background: [Searching for SHRINCS parameters](https://blog.blockstream.com/searching-for-shrincs-parameters/)
- Model: [docs/model.md](docs/model.md); BGS-CC search: [docs/bgs_cc.md](docs/bgs_cc.md)

## Quick start

Without Sage, with Python 3.12, numpy and Node 22, as in CI:

    make check-local

This generates the data from `model/model.py`, the model in Python, and runs the tests. The data are the sweep CSVs and the BGS-CC candidates in `build/`, `site/data.json`, and one `site/data-q<budget>.json` per other signature budget.

With SageMath 10.4, as CI generates what it publishes:

    make generate PYTHON="sage -python"

This takes about 20 minutes and runs four steps:

1. `make sweeps`: `scripts/sweep.sage` evaluates the grid of `parameters.json` with the model of `model/` and writes the two sweep CSVs into `build/`.
2. `make data`: `scripts/bgs_cc_search.py` selects the BGS-CC candidates from the sets of `bgs_cc/`, under the current hypertree costs. `scripts/export_site_data.sage` then writes `site/data.json` and, per other signature budget, the `site/data-q<budget>.json` that the explorer loads when its budget slider moves there.
3. `make figures`: `scripts/report_figures.py` draws the report's figures into `build/figures/`.
4. `make test`: `tests/run.py`.

The pages fetch the site data, so one of the two commands has to run before they open. Then serve the repository, for example with `python3 -m http.server`, and go to http://localhost:8000/site/.

## Layout

- `parameters.json`: the search grids, the S_wn table, the UXMSS bounds, the security target and the SLH-DSA-128s baseline.
- `model/`: the model in Sage. `costs.sage` covers SLH-DSA and its variants, `bgs_cc.sage` BGS-CC under their hypertrees, `security.sage` FORS and PORS+FP, `stateful.sage` XMSS, XMSS-MT and UXMSS. `model.py` is the same model in Python, for the tests, the BGS-CC search and `make check-local`.
- `scripts/`: the sweep, the export of the site data, the report's figures, and the BGS-CC search (`bgs_cc_search.py`) with the check of its security bound (`bgs_cc_check.py`).
- `bgs_cc/`: the BGS-CC parameter sets the search kept, one file per signature budget. The candidates of the explorer are generated from them.
- `site/`: the three pages. `index.html` shows the pinned parameters. `stateless.html` explores the candidates at a signature budget from 2^20 to 2^60 and compares one of your own. `stateful.html` compares XMSS, XMSS-MT and UXMSS with SLH-DSA-128s. `site/js/model.js` is the model in the browser.
- `document/`: the report in LaTeX. CI builds it and publishes it with the site; a tag also attaches it, `site/data.json` and the sweep CSVs to a release.
- `tests/`: the tests by area (`python3 tests/run.py [model] [generated] [site] [sage]`), the fixtures and the site snapshot.
- `third_party/octopus_pmf.py`: the size distribution of the Octopus authentication set, for PORS+FP (MIT, from [PORS-FP](https://github.com/MehdiAbri/PORS-FP)). `site/js/octopus_pmf.js` ports it.
- `reference/`: the parameter search script of the [SPHINCS+ specification](https://sphincs.org/data/sphincs+-specification.pdf), updated for SageMath 9.
- `build/`: what the commands above generate, apart from the site data. Not in git.

## Changing the model or the pages

- The model exists three times: `model/*.sage` generates the data, `model/model.py` serves the tests and the BGS-CC search, and `site/js/model.js` the pages. A change goes into all three, and the tests compare them.
- `tests/fixtures.json` pins values of the model. `make fixtures` lists those that differ from the code; after an intended change, `make fixtures WRITE=1` updates them.
- `make site-snapshot` compares the numbers the pages show with `tests/site_snapshot.json`; CI runs it on every pull request. To run it yourself, it needs the site data and, once, `npm install && npx playwright install chromium`. After an intended change, `make site-snapshot UPDATE=1` records the new numbers.
- Run `make check-local` before pushing.
