# Incident catalog - real cases that are NOT in the scored corpus (and why)

These are real, documented EIP-7702 incidents we studied but deliberately keep OUT of the two-sided
scored corpus, because the harness's threat model (a wallet/account-logic flaw an adversary can
trigger) does not cover them. Listing them here keeps the record honest: we do not quietly drop a
case, and we do not fabricate a vulnerable delegate just to make the harness "catch" it.

## inferno (Inferno Drainer batched 7702 drain, 2025-05, ~$146.5K)

- **Why out of scope (threat model, see docs/DESIGN.md §10).** Per our own provenance and SlowMist's
  analysis, the victim's EOA was delegated to **MetaMask's own legitimate EIP-7702 Delegator** - not a
  bespoke malicious contract. The loss came from the victim being **phished into signing** a malicious
  batch that the legitimate delegate then executed. That is a signature/phishing compromise of the
  user, not a flaw in the delegate's code that an unauthorized party can exploit on-chain.
- **What we removed.** The earlier fixture modeled a fabricated `drainBatch((address,uint256)[])`
  entrypoint whose selector happened to match our `CallerSpoofSweepProbe` list - a tautology (the
  probe "caught" an ABI we invented). The legitimate MetaMask Delegator exposes no such open drain.
- **Consequence.** A dynamic adversarial harness correctly has nothing to detect here: an outside
  probe cannot forge the owner's signature, and the delegate itself is safe. Scoring it either way
  would be dishonest. It stays catalogued, not scored.

## sven (sven.eth 7702 drain, 2026-10-14) and binance14 (Binance hot-wallet 7702 drain, 2026-10-29)

Both are attacker-GATED private sweepers: the real delegate drains only for a hardcoded attacker
caller (sven's `run(address,bytes)`, binance's private sweeper), which is a **key/caller compromise**
(the attacker already controls the signer/caller). An unauthorized outsider cannot trigger them.

- **Why out of scope (rigor audit 3).** Scoring them as SAFE was an overclaim: SAFE would be a TN on
  the attacker's own malicious code, and "an outsider cannot trigger it" is not "the code is safe".
  Our own threat model (docs/DESIGN.md §10) places key/caller compromise outside scope. So they are
  REMOVED from the scored corpus and catalogued here, like inferno - not counted either way.
- **What we removed.** The `sven`/`binance14` fixtures and their scored tests + manifest rows. The
  mechanism (one phished/compromised delegation handing the account to a private sweeper) is real and
  documented; it is simply not something a two-sided adversarial harness can or should "detect".
- The genuinely outsider-triggerable sweeper class IS scored: `crimeenjoyor` (receive-forward), which
  any inbound value drains, and the real on-chain EERA sweeper in the fork replay.
