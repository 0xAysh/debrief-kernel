.PHONY: check-fast check-boundary vendor fmt clippy test

CARGO_FLAGS := --locked $(if $(wildcard vendor),--offline,)

check-fast:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets $(CARGO_FLAGS) -- -D warnings
	cargo test --workspace --lib --tests $(CARGO_FLAGS) -- --skip slow_

check-boundary:
	@echo "Checking dk-core dependency boundary..."
	@bash -euo pipefail -c 'TREE=$$(cargo tree -p dk-core $(CARGO_FLAGS)); if echo "$$TREE" | grep -Eq "\b(tokio|reqwest|hyper|axum|dk-daemon|dk-mcp|dk-cli)\b"; then echo "Forbidden dependency found in dk-core!"; exit 1; fi'
	@echo "dk-core dependency boundary OK."

vendor:
	cargo vendor vendor
	cp .cargo/config.offline.toml .cargo/config.toml

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets $(CARGO_FLAGS) -- -D warnings

test:
	cargo test --workspace --lib --tests $(CARGO_FLAGS)
