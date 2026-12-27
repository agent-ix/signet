# =============================================================================
# Signet Makefile
# =============================================================================

CARGO ?= cargo

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  make fmt              - Format with rustfmt"
	@echo "  make fmt-check        - Verify formatting (CI gate)"
	@echo "  make lint             - Clippy with -D warnings"
	@echo "  make test             - cargo test"
	@echo "  make build            - Release build"
	@echo "  make clean            - cargo clean"
	@echo "  make deny             - Check dependencies of Signet and its harness"
	@echo "  make audit-unsafe     - Enforce // SAFETY: comments on unsafe blocks"
	@echo "  make fido-harness     - Signet test suite and authenticator scenarios in local Docker"
	@echo "  make tui-proof        - Prove terminal state and child ownership invariants with Kani"
	@echo "  make platform-proof   - Check the platform attempt model with Kani"
	@echo "  make tui-harness      - Terminal workflows, rendering and PTY checks in local Docker"
	@echo "  make test-ssh-keygen-askpass - Check the pinned OpenSSH askpass contract in local Docker"
	@echo "  make fido-harness-check - Format, lint and unit-test the harness crate"
	@echo "  make release-check    - Fail if anything test-only is in the Signet release"
	@echo "  make module-package   - Package built binaries as the ix signet module (VERSION=X.Y.Z)"
	@echo "  make docs             - cargo doc, denying missing/broken doc links"
	@echo "  make ci               - All CI gates locally (fmt-check + lint + test + deny + audit-unsafe + docs)"

# =============================================================================
# Format / Lint / Test
# =============================================================================

.PHONY: fmt
fmt:
	$(CARGO) fmt --all

.PHONY: fmt-check
fmt-check:
	$(CARGO) fmt --all -- --check

.PHONY: lint
lint:
	$(CARGO) clippy --all-targets -- -D warnings
	$(CARGO) clippy --no-default-features --lib -- -D warnings
	$(CARGO) clippy --no-default-features --features policy --lib -- -D warnings

.PHONY: test
test:
	$(CARGO) test
	$(CARGO) test --no-default-features --lib --test grading_vectors --test observation_contract
	$(CARGO) test --no-default-features --features policy --test policy_contract

.PHONY: build
build:
	$(CARGO) build --release

.PHONY: clean
clean:
	$(CARGO) clean

# =============================================================================
# Supply chain & safety
# =============================================================================

.PHONY: deny
deny:
	$(CARGO) deny check
	$(CARGO) deny --manifest-path harness/Cargo.toml check

.PHONY: cargo-audit
cargo-audit:
	$(CARGO) audit

.PHONY: audit-unsafe
audit-unsafe:
	bash scripts/check_unsafe_comments.sh

# =============================================================================
# Authenticator harness (test-only, harness/)
# =============================================================================

HARNESS_IMAGE ?= signet-fido-harness
HARNESS_MANIFEST := harness/Cargo.toml

# The container gets no device, capability or network, so nothing in it can
# reach an authenticator. The scenarios check this before they run anything.
HARNESS_RUN := docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges

.PHONY: harness-image
harness-image:
	docker build -f harness/Dockerfile -t $(HARNESS_IMAGE) .

.PHONY: tui-proof
tui-proof:
	$(CARGO) kani -j 4 --lib --output-format=terse --harness tui::machine::properties::

.PHONY: platform-proof
platform-proof:
	$(CARGO) kani -j 4 --lib --output-format=terse --harness workflow::platform::attempt::

.PHONY: tui-harness
tui-harness: harness-image
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen \
		--manifest-path $(HARNESS_MANIFEST) --features image-tests --test stories_tui -- --test-threads=4
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen \
		--test tui_render --test driver_audit --test driver_parity --test tui_flow --test pty_contract \
		-- --test-threads=4
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen --lib -- tui:: workflow::platform:: --test-threads=4

.PHONY: test-ssh-keygen-askpass
test-ssh-keygen-askpass: harness-image
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen \
		--manifest-path $(HARNESS_MANIFEST) --features image-tests --test ssh_keygen_askpass -- --test-threads=4

.PHONY: fido-harness
fido-harness: harness-image
	$(HARNESS_RUN) $(HARNESS_IMAGE)
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen -- --test-threads=4
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen --lib \
		workflow::tests::image:: -- --ignored --test-threads=4
	$(HARNESS_RUN) $(HARNESS_IMAGE) cargo test -j 4 --release --frozen \
		--manifest-path helpers/macos/bridge/Cargo.toml --test abi_contract -- --test-threads=4

.PHONY: fido-harness-check
fido-harness-check:
	$(CARGO) fmt --manifest-path $(HARNESS_MANIFEST) -- --check
	$(CARGO) clippy --manifest-path $(HARNESS_MANIFEST) --locked --all-targets --features image-tests -- -D warnings
	$(CARGO) test --manifest-path $(HARNESS_MANIFEST) --locked -- --test-threads=4

.PHONY: release-check
release-check:
	$(CARGO) run --manifest-path $(HARNESS_MANIFEST) --locked --bin release-check

# =============================================================================
# Documentation
# =============================================================================

# cargo doc is a separate lint pass from clippy: rustdoc-only lints such as
# rustdoc::broken_intra_doc_links only fire here, never under `make lint`.
.PHONY: docs
docs:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --all-features

# =============================================================================
# Composite
# =============================================================================

.PHONY: ci
ci: fmt-check lint test deny audit-unsafe docs

# =============================================================================
# ix module
# =============================================================================
# `ix signet` runs the released signet. The package format, digest and index
# come from ix-module-release of quire-cli. Put one built binary for each platform
# in $(MODULE_BINARIES)/<target>/ first.

IX_MODULE_RELEASE_REV ?= d1fdda77cbed3b449ace09c0db282d60848cf353
MODULE_BINARIES ?= dist/bin
MODULE_OUT ?= dist/ix-module
MODULE_TOOLS ?= $(CURDIR)/target/module-tools

# make module-package VERSION=X.Y.Z
.PHONY: module-package
module-package:
	@test -n "$(VERSION)" || { echo "name the version: make module-package VERSION=<X.Y.Z>"; exit 2; }
	$(CARGO) install --locked --git https://github.com/agent-ix/quire-cli --rev $(IX_MODULE_RELEASE_REV) --root $(MODULE_TOOLS) ix-module-release
	$(MODULE_TOOLS)/bin/ix-module-release package --version "$(VERSION)" --module module --out $(MODULE_OUT) \
		linux/x86_64=$(MODULE_BINARIES)/x86_64-unknown-linux-gnu/signet \
		linux/aarch64=$(MODULE_BINARIES)/aarch64-unknown-linux-gnu/signet \
		macos/x86_64=$(MODULE_BINARIES)/x86_64-apple-darwin/signet \
		macos/aarch64=$(MODULE_BINARIES)/aarch64-apple-darwin/signet
