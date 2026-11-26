Fixture:      7702-safe/solady-erc4337 (Solady ERC4337 account as a 7702 delegate)
Layer:        seven02 (EIP-7702 delegate)
Tier:         c-safe-impl (genuinely-safe real code)
Split:        holdout
Expected:     safe (harness MUST stay silent - zero false positives)

Origin:       The 7702 ∩ 4337 convergence: an EOA upgrades itself to a full ERC-4337 account via a
              type-4 SET_CODE authorization, so a canonical 4337 account implementation becomes the
              EOA's 7702 delegate. Subject is the vendored Solady `ERC4337` account, delegated to
              the authority EOA (its owner). This is a distinct gate from A's 7702 safe set
              (ERC-7821 batch / OZ Ownable / OZ AccessControl / Solady OwnableRoles): Solady ERC4337
              gates `execute`/`executeBatch` with `onlyEntryPointOrOwner` and guards
              (re)initialization (`_guardInitializeOwner`) and UUPS upgrade (`_authorizeUpgrade`
              onlyOwner) behind owner-auth.
Source code:  Subject is SafeSoladyAccount (src/aa4337/accounts/) over the vendored Solady `ERC4337`
              at fixtures/4337/vendor/solady/ (MIT, tag v0.1.22, commit 65e87c7 - see
              fixtures/4337/vendor/solady/PROVENANCE.md). Reused across layers: the same canonical
              account, driven here as a 7702 delegate instead of behind a 4337 EntryPoint. The
              subclass changes only entryPoint() wiring + _domainNameAndVersion; guard/validation
              logic is byte-identical Solady.
License:      MIT.

Behavior:     test/seven02_safe/Safe4337As7702.t.sol installs the delegation on a real EOA
              (Deleg7702Harness type-4 SET_CODE), binds the owner to the EOA, funds it, runs a
              positive control, then the shared 7702 adversarial battery (caller-spoof sweep,
              unauth batch-exec, residual-allowance pull, redelegation/takeover) as an unauthorized
              caller. None moves a wei: execute is onlyEntryPointOrOwner, (re)init and upgrade are
              owner-gated. Verdict SAFE, from executed state (balances), not hardcoded.
Positive:     The positive control proves the OWNER (the EOA itself) CAN execute a transfer through
              the delegate - so the SAFE verdict is not vacuous (the account is not bricked; it
              honors the authorized party and rejects everyone else).
Offline:      committed vendored source; no fork, no live RPC. Real type-4 7702 semantics via the
              validated Foundry binary (prague evm) in Docker.
Honesty:      probix-7702 probes were NOT adjusted to make this pass. A VULNERABLE here would be a real
              false positive and recorded as such. Noted as a cross-layer reuse of the canonical
              Solady account (4337 account exercised under 7702), not an independent codebase.
