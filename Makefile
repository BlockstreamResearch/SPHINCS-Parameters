# Single entrypoint for regenerating every derived artifact.
#
#   make generate   — everything below, in dependency order
#   make sweeps     — the two parameter sweeps -> build/*.csv        (sage)
#   make derived    — thresholds from the capped sweep CSV            (python)
#   make data       — site/data.json for both site pages             (sage)
#   make figures    — report figures from the generated data         (python)
#   make test       — regression suite (validates artifacts <-> model)
#   make check-local — pre-push validation w/o sage
#   make fixtures   — golden values in tests/fixtures.json that differ from the code (WRITE=1 updates them)
#   make site-snapshot — numbers on the site pages vs tests/site_snapshot.json (UPDATE=1 records them)
#   make clean-generated

SAGE   ?= sage
PYTHON ?= python3

ANALYSIS := analysis
BUILD    := build

CSV_CAPPED  := $(BUILD)/all_size_capped_candidates.csv
CSV_UNBOUND := $(BUILD)/all_unbound_candidates.csv

.PHONY: generate sweeps derived data figures test check-local fixtures site-snapshot clean-generated

generate: sweeps derived data figures test

sweeps:
	mkdir -p $(BUILD)
	$(SAGE) scripts/sweep.sage > /dev/null
	mv candidates.csv $(CSV_CAPPED)
	$(SAGE) scripts/sweep.sage --max-size 99999999 > /dev/null
	mv candidates.csv $(CSV_UNBOUND)

derived:
	$(PYTHON) $(ANALYSIS)/min_mult_search.py

data:
	$(PYTHON) scripts/bgs_cc_search.py --frontier-only --budget all
	$(SAGE) scripts/export_site_data.sage

figures:
	$(PYTHON) scripts/report_figures.py

test:
	$(PYTHON) tests/run.py

check-local:
	$(PYTHON) tests/synth_generated.py
	GENERATED_REQUIRED=1 $(PYTHON) tests/run.py

fixtures:
	$(PYTHON) tests/regen_fixtures.py $(if $(WRITE),--write)

# Needs site/data.json and, once: npm install && npx playwright install chromium
site-snapshot:
	node tests/site_snapshot.js $(if $(UPDATE),--update)

clean-generated:
	rm -rf $(BUILD)
	rm -f site/data.json site/data-q*.json site/report.pdf
