Fixture:      7702-safe/eip7702proxy (Solady EIP7702Proxy relay as a 7702 delegate)
Layer:        seven02 (EIP-7702 delegate)
Tier:         c-safe-impl (genuinely-safe real code)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Origin:       Solady `EIP7702Proxy` - the canonical "relay proxy for EIP-7702 delegations", i.e. the
              real pattern for an UPGRADEABLE EIP-7702 account that does not require re-delegation:
              EOA -> EIP7702Proxy (relay) -> account implementation. The implementation can be
              upgraded later, but only by the proxy admin; the admin selectors (upgrade / changeAdmin)
              are honoured only when the proxy itself is the callee, so an unauthorized caller driving
              the EOA cannot repoint the implementation.
Source code:  Vendored byte-identical: fixtures/7702-safe/vendor/solady/accounts/EIP7702Proxy.sol.
              Repo Vectorized/solady, tag v0.1.22, path src/accounts/EIP7702Proxy.sol. MIT.
              sha256(vendored) = 6769a5657c4e976242f2317e6133367dd39879a0cdfd6f528f94d1fc0ee36b73
              (9860 bytes; self-contained - NO imports). Upstream build note in file header:
              "solc: 0.8.28, optimization runs: 200, evm version: cancun"; pragma ^0.8.24 so it
              compiles under our pinned prague toolchain unchanged.
              Backend default implementation is SafeSoladyAccount (src/aa4337/accounts/) over the
              vendored Solady ERC4337 (fixtures/4337/vendor/solady/, MIT v0.1.22 commit 65e87c7) -
              a gated executor; the relay is the subject of this fixture.
License:      MIT (both EIP7702Proxy and the backend account are Solady MIT).

Behavior:     test/seven02_safe/SafeEip7702Proxy.t.sol delegates a real EOA to the relay (type-4
              SET_CODE), binds the owner, funds it, runs a positive control, then the shared 7702
              adversarial battery as an unauthorized caller. Nothing moves:
                - caller-spoof / unauth batch-exec / residual: the backend gates execute to the owner;
                - redelegation/takeover: the probe's upgrade()/setImplementation()/upgradeTo() calls
                  hit the EOA (not the proxy's own address), so the relay's admin block is skipped and
                  the calldata is forwarded to the backend, which has no such function / reverts -
                  the implementation is NOT repointed. Verdict SAFE, from executed state.
Positive:     The positive control proves the owner (the EOA) CAN operate the account through the
              relay - the SAFE verdict is not vacuous.
Offline:      committed vendored source; no fork, no live RPC. Real type-4 7702 semantics via the
              validated Foundry binary (prague evm) in Docker.
Honesty:      probix-7702 probes were NOT adjusted to make this pass. A VULNERABLE here would be a real
              false positive and recorded as such. Distinct safe surface: the upgradeable-7702 relay
              + its admin-gated implementation upgrade.
