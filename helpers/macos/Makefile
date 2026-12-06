CARGO_TARGET_DIR ?= $(abspath ../../target)
OWNER = peter@draco:signet-mac
ADMIT = ix-build run --owner $(OWNER) --ticket EA-207 --class block --memory 8GiB --

.PHONY: build test fmt-check lint dependency-check figures figures-check

build:
	$(ADMIT) env CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo build --manifest-path bridge/Cargo.toml -j4 --locked

test: build
	$(ADMIT) env CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo test --manifest-path bridge/Cargo.toml -j4 --locked -- --test-threads=4

fmt-check:
	cargo fmt --manifest-path bridge/Cargo.toml -- --check

lint:
	$(ADMIT) env CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo clippy --manifest-path bridge/Cargo.toml -j4 --locked --all-targets -- -D warnings

dependency-check:
	$(ADMIT) cargo deny --manifest-path bridge/Cargo.toml check --config deny.toml licenses sources

figures:
	ixd build docs/images/figures.json --out docs/images --root ../..

figures-check:
	ixd build docs/images/figures.json --out docs/images --root ../.. --check
