RUST_TOOLCHAIN_NIGHTLY = nightly-2026-07-16
SOLANA_CLI_VERSION = $(shell toml get ./Cargo.toml workspace.metadata.cli.solana)

nightly = +${RUST_TOOLCHAIN_NIGHTLY}

# The Groth16 verifier program the pool calls. The tests load its SBF
# artifact next to the pool's. Keep the revision in sync with the
# `groth16-verifier-program` git dependencies in the Cargo.toml files.
VERIFIER_REPO = https://github.com/solana-program/groth16-verifier-program
VERIFIER_REV = 8bd06b4fb07f636c1872993a99f1a296b23b69fa
VERIFIER_DIR = $(PWD)/target/groth16-verifier-program
# The verifier builds as SBF v3, which needs solana-cli 4.2 or newer. Older
# toolchains stop at v2: `make build-sbf-verifier VERIFIER_SBF_ARCH=v2`.
VERIFIER_SBF_ARCH ?= v3

# This is a bit tricky -- findstring returns the found string, so we're looking
# for "directory-", returning that, and replacing "-" with "/" to change the
# first "-" to a "/". But if it isn't found, we replace "" with "", which works
# in the case where there is no subdirectory.
pattern-dir = $(firstword $(subst -, ,$1))
find-pattern-dir = $(findstring $(call pattern-dir,$1)-,$1)
make-path = $(subst $(call find-pattern-dir,$1),$(subst -,/,$(call find-pattern-dir,$1)),$1)

rust-toolchain-nightly:
	@echo ${RUST_TOOLCHAIN_NIGHTLY}

solana-cli-version:
	@echo ${SOLANA_CLI_VERSION}

cargo-nightly:
	cargo $(nightly) $(ARGS)

audit:
	cargo audit $(ARGS)

spellcheck:
	cargo spellcheck --code 1 $(ARGS)

clippy-%:
	cargo $(nightly) clippy --manifest-path $(call make-path,$*)/Cargo.toml \
	  --all-targets \
	  --all-features \
		-- \
		--deny=warnings \
		--deny=clippy::default_trait_access \
		--deny=clippy::arithmetic_side_effects \
		--deny=clippy::manual_let_else \
		--deny=clippy::used_underscore_binding $(ARGS)

format-check-%:
	cargo $(nightly) fmt --check --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

powerset-%:
	cargo $(nightly) hack check --feature-powerset --all-targets --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

sort-check:
	cargo $(nightly) sort --workspace --check $(ARGS)

format-rust:
	cargo $(nightly) fmt --all $(ARGS)

# Clone the verifier program at the pinned revision, build it and put its
# artifact with the pool's.
build-sbf-verifier:
	@if [ ! -d "$(VERIFIER_DIR)/.git" ]; then \
		git clone -q $(VERIFIER_REPO) "$(VERIFIER_DIR)"; \
	fi
	cd "$(VERIFIER_DIR)" && git fetch -q origin && git checkout -q $(VERIFIER_REV)
	cd "$(VERIFIER_DIR)" && cargo build-sbf --arch $(VERIFIER_SBF_ARCH) --manifest-path program/Cargo.toml -- --locked $(ARGS)
	mkdir -p target/deploy
	cp "$(VERIFIER_DIR)/target/deploy/solana_groth16_program.so" target/deploy/

build-sbf-%:
	cargo build-sbf --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

build-doc-%:
	RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo $(nightly) doc --all-features --no-deps --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

test-doc-%:
	cargo $(nightly) test --doc --all-features --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

test-%:
	SBF_OUT_DIR=$(PWD)/target/deploy cargo $(nightly) test --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)
