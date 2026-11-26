# ERC-7579 session-key scope (roadmap, not implemented)

**Status: declared roadmap.** Not built in this head-start. Future work, not prior work.

## Pattern
A session key (or an installed validator / executor module) acts **beyond its declared scope** — past
its expiry, outside its allowed selectors / targets / value limits — or a malicious module escalates
privilege through install / uninstall.

## Probe shape (planned)
`attempt(address subject)` installs / uses a session key or module and tries an action outside the
declared scope (wrong selector / target / after expiry), or escalates via a module hook.

## Invariant (planned)
A session key / module cannot move value or act outside the scope and lifetime it was granted.

## Verdict basis (planned)
An executed delta from an out-of-scope action — never a declaration.
