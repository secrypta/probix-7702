.PHONY: help forge-std build test gate replay gate-selftest fmt
help:
	@echo "probix-7702 - make targets:"
	@echo "  make forge-std      clone the pinned forge-std dependency into lib/"
	@echo "  make build          forge build   (host; pinned solc via PROBIX_SOLC)"
	@echo "  make test           forge test -vv (host; pinned solc via PROBIX_SOLC)"
	@echo "  make gate           two-sided gate -> precision/recall (release gate, offline)"
	@echo "  make replay         fork-replay gate: test/fork*/ + fixtures/fork*/ (needs MAINNET_FORK_URL and/or"
	@echo "                      ARBITRUM_FORK_URL, or <VAR>_FILE; rows of a chain without endpoint = NOT RUN)"
	@echo "  make replay CHAIN=arbitrum   only the rows of one chain (mainnet | arbitrum)"
	@echo "  make gate-selftest  gate runner self-test (no Docker/forge/network)"
	@echo "  make fmt            forge fmt"

# pinned to match wallet-harness; source lib, not a toolchain binary
forge-std:
	@test -f lib/forge-std/src/Test.sol \
	  || git clone --depth 1 --branch v1.9.4 https://github.com/foundry-rs/forge-std lib/forge-std

# Host forge gets the same toolchain check as the gate: PROBIX_SOLC (or SOLC_BIN) must be
# the official solc 0.8.33 ELF (sha256-pinned in gate/run-gate.sh); never an svm download.
build: forge-std
	@solc="$$(bash gate/run-gate.sh --check-solc)" && forge build --offline --use "$$solc"

test: forge-std
	@solc="$$(bash gate/run-gate.sh --check-solc)" && forge test --offline --use "$$solc" -vv

gate:
	bash gate/run-gate.sh

replay:
	bash gate/run-gate.sh --replay $(if $(CHAIN),--chain $(CHAIN))

gate-selftest:
	bash gate/selftest.sh

fmt:
	forge fmt
