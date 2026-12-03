# Security

sigroot is pre-alpha. It has not been audited and must not be used with real assets.
Only the latest commit on `main` is supported; there are no maintained release branches.

## Reporting

Open a [GitHub issue](https://github.com/aletheia-labs/sigroot/issues) with a title
starting with `[security]`. The maintainer adds the label.

Reports are public on purpose: every user sees the same information at the same time,
and the issue tracker is the project's backlog. The cost is that a flaw is visible
before a fix exists. There is no private channel.

Include the commit, the enabled features, the target, and the smallest input that shows
the problem. Use public test vectors or synthetic data only. Never post a real
mnemonic, private key, seed, or memory dump.

The project has one maintainer and no response-time guarantee.

## What to report

Report these as security issues. The list defines what the project treats as a
security bug; it is not a claim that none exist.

- A wrong key, address, signing hash, or signature for a valid input.
- A mnemonic, key, signature, or encoding accepted although it is invalid.
- Secret material in `Debug` output, in an error, or left in a sigroot-owned buffer
  after drop.
- A panic reachable through the public API.
- A signature with high `s`.
- A transaction's chain ID missing from, or wrongly encoded in, its signing preimage.
- `Policy::check` returning `Ok` for a transaction that breaks one of its rules.
- A result that differs from the upstream test vectors or reference implementations
  the tests compare against.

## What sigroot does not protect against

- **Side channels and physical attacks.** Constant-time behaviour is whatever the
  RustCrypto crates provide; it has not been measured on any target. Fault injection
  and power analysis are out of scope.
- **Weak entropy.** The caller supplies the `Entropy` source. `OsEntropy` trusts the
  operating system.
- **Copies outside sigroot's control.** Secrets are zeroized on drop, but copies made
  by the compiler when moving a value, by the caller, by swap, or by a core dump are
  not.
- **A compromised host, toolchain, or build pipeline.**
- **Signing without a policy.** `Policy` is a check the caller runs before signing. The
  signer does not enforce it.
- **Blind signing.** With `unchecked-prehash` the signer signs any 32-byte digest.

## Dependencies

`Cargo.lock` fixes the versions tested in this repository; it does not pin what a
downstream build resolves. `cargo deny` and `cargo vet` run in CI, but `cargo vet`
passes with exemptions, so a green run does not mean every dependency was audited.

Report a flaw in a dependency to its maintainers, and open an issue here if it affects
sigroot.
