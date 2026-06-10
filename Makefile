SHELL := /bin/bash
.DEFAULT_GOAL := help

# Standalone course repo (styled after paiml/rust-de-specialization).
# Source of record: SVG / Markdown / Lua + the netprobe Rust crate. Rendered
# media (PNG/MP4) is regenerated from source, never committed.

CRATES := dhcpwire

.PHONY: help lint lint-md lint-contracts comply rust validate check score clean

help: ## Show this help
	grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
	awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-16s\033[0m %s\n", $$1, $$2}'

lint: lint-md ## Markdown lint (no tabs)
	@echo "=== Markdown lint passed ==="

lint-md: ## Reject literal tabs in markdown
	@echo "=== Markdown lint (no tabs) ==="
	@find . -name '*.md' -not -path './.git/*' -not -path '*/target/*' | \
		xargs -I{} sh -c 'grep -Pn "\t" "$$1" && echo "FAIL: tab in $$1" && exit 1 || true' _ {}
	@echo "  no tabs found"

lint-contracts: ## Validate provable contracts with pv (skips if absent)
	@echo "=== Contract validation (pv) ==="
	@if ! command -v pv >/dev/null 2>&1; then echo "  pv not installed — skipping"; else \
		shopt -s nullglob; for f in contracts/*-v*.yaml; do \
			pv validate "$$f" 2>&1 | tail -2 | grep -q "Contract is valid" || { echo "FAIL: $$f"; pv validate "$$f"; exit 1; }; \
			echo "  valid: $$f"; done; fi
	@echo "=== Contract lint passed ==="

comply: ## PMAT quality gate (skips if pmat absent)
	@if ! command -v pmat >/dev/null 2>&1; then echo "  pmat not installed — skipping"; else \
		pmat quality-gate --checks complexity,dead-code,satd,security,duplicates,provability --fail-on-violation; fi

score: ## PMAT unified score
	@command -v pmat >/dev/null 2>&1 && pmat score || echo "  pmat not installed — skipping"

rust: ## fmt-check + clippy + test the Rust crate(s)
	@for c in $(CRATES); do \
		echo "=== Rust: $$c ==="; \
		cargo fmt --manifest-path $$c/Cargo.toml -- --check || exit 1; \
		cargo clippy --manifest-path $$c/Cargo.toml --all-targets -- -D warnings || exit 1; \
		cargo test --manifest-path $$c/Cargo.toml || exit 1; \
	done

validate: ## Structural checks (outline, capstone, assets, README)
	@echo "=== Course structure ==="
	@test -f outline.md || { echo "FAIL: outline.md missing"; exit 1; }
	@test -f capstone.md || { echo "FAIL: capstone.md missing"; exit 1; }
	@for s in "## Deliverables" "## Evaluation Criteria" "## Share Your Work"; do \
		grep -qF "$$s" capstone.md || { echo "FAIL: capstone.md missing $$s"; exit 1; }; done
	@test $$(ls coursera-assets/*.md 2>/dev/null | wc -l) -ge 1 || { echo "FAIL: no coursera-assets"; exit 1; }
	@test $$(ls slides/*-title.svg 2>/dev/null | wc -l) -ge 1 || { echo "FAIL: no slide animations"; exit 1; }
	@grep -q "DHCP from Scratch" README.md || { echo "FAIL: README missing course title"; exit 1; }
	@echo "  outline + capstone (3 sections) + coursera-assets + slides + README present"

check: lint lint-contracts comply rust validate ## Full gate
	@echo "=== All quality gates passed ==="

clean: ## Remove build/tooling artifacts
	rm -rf .pmat .pmat-metrics .pmat-work
	@for c in $(CRATES); do cargo clean --manifest-path $$c/Cargo.toml 2>/dev/null || true; done
