# sigroot

A modular Rust wallet core for offline signing and multichain self-custody.

> **Status: pre-alpha.** Not audited, not for use with real assets.

See [SECURITY.md](SECURITY.md) for how to report problems and what is out of scope.

## Vision

sigroot is a minimal Rust library for building secure cryptocurrency wallets. Its purpose is to provide a small, understandable, and verifiable foundation for key management, address handling, transaction authorization, and offline signing.

The first practical use case is a personal wallet application running on a dedicated, hardened computer. The library should also be useful to independent developers building desktop wallets, cold-wallet tools, hardware signers, and other security-sensitive applications.

Today nothing can be trusted by default: not dependencies, not toolchains, not build pipelines, not hosts, and not the code itself. The only realistic path to something truly secure is radical minimalism, simplicity, and strong verification on many independent levels. Every line of code, every dependency, and every feature must justify its existence, and every claim must be backed by evidence for the exact operation and configuration it covers.

## Principles

- **No keys or elliptic-curve code by default.** Key handling and its cryptographic dependencies are opted into by name; the base needs only Keccak.
- **A feature exists only where it gates a dependency or a risky capability.** Everything else is always compiled, and the linker drops what is not used.
- **`no_std` and size are priorities.** See below.
- **No runtime baggage.** No network, filesystem, database, UI, async runtime, or global state. The host supplies entropy, storage, transport, and display.
- **Established cryptography only.** sigroot composes reviewed implementations; it does not implement its own primitives.
- **Refuse rather than guess.** Unsupported profiles, networks, or transaction types are errors, never a silent fallback.

## `no_std` and size

Every crate is unconditionally `#![no_std]`. All functionality works without an allocator, except Unicode passphrases (`nfkd`), which link `alloc`. In `sigroot-eth`, `std` only adds `OsEntropy`.

- Fixed-size types for keys, signatures, and addresses.
- Decoding borrows from the input; encoding writes into a caller-provided buffer; hashing is streamed.
- Inputs have explicit size limits.
- Errors implement `core::error::Error`.
- Dependencies are used with `default-features = false`.

CI checks every combination of non-`std` features for a bare-metal target and links a check binary that uses every allocator-free feature without a global allocator. It reports that binary's size with `llvm-size`; the size is not a finished firmware image and is not checked against a limit.

## Memory hygiene

Secrets live in containers that zeroize on drop, intermediate scalars are wrapped in `Zeroizing`, and `hmac` and `sha2` are built with `zeroize`, so hash and HMAC states are cleared on drop.

Not covered: stack temporaries inside dependencies (for example the padded HMAC key in `hmac` ([RustCrypto/MACs#255](https://github.com/RustCrypto/MACs/issues/255)), intermediate digests in `digest`, internals of `k256`) and copies made by the compiler. Where this matters, call [`zeroize::zeroize_stack`](https://docs.rs/zeroize/latest/zeroize/fn.zeroize_stack.html) after the sensitive operation, from a wrapper that is not inlined. This is best effort only.

## Crates

| Crate | Responsibility |
| --- | --- |
| `sigroot-core` | Error types, secret containers (redacted `Debug`, zeroize on drop, no `Serialize`), fallible `Entropy` trait. |
| `sigroot-hd` | BIP-39 mnemonics and BIP-32 secp256k1 derivation. |
| `sigroot-eth` | Ethereum: addresses, keys, signing payloads, transactions, interpretation, policy. |

Cargo unifies features across the dependency graph, so they reduce what gets compiled but are not a security boundary. Every feature combination is checked in CI. Check the effective feature set with `cargo tree -e features`.

## Ethereum

### Layers

Each layer depends only on the layers below it.

```text
L3  mnemonic ── nfkd
L2  keys ── unchecked-prehash
L1  verify
L0  (always)  addresses, payloads, transactions, ERC-20 interpretation, policy
```

### Features of `sigroot-eth`

| Feature | Provides | Implies | Dependencies |
| --- | --- | --- | --- |
| *(none)* | `Address`, `ChainId`, `U256`, `Signature` with low-`s` enforcement, `Payload`, `Signer`, `PersonalMessage`, `LegacyTx`, `Eip2930Tx`, `Eip1559Tx`, `AccessList`, `Erc20Call`, `Policy`, errors. | | `sha3` |
| `verify` | `PublicKey`, address derivation, public key recovery, and signature verification. | | `k256` |
| `keys` | In-memory `SigningKey` implementing `Signer`. | `verify` | `hmac`, `sha2`, `zeroize` |
| `mnemonic` | BIP-39 generation and import, BIP-32 derivation according to a wallet profile. | `keys` | `sigroot-hd` |
| `nfkd` | Unicode passphrases, NFKD normalized in a zeroized stack buffer. | `mnemonic` | `unicode-normalization` |
| `unchecked-prehash` | Payload over a raw 32-byte digest. Bypasses interpretation and policy. | `keys` | |
| `std` | `OsEntropy` backed by the operating system. | | `getrandom` |

Transaction types encode, decode, hash, and assemble signed transactions. Legacy transactions are EIP-155 only. Decoding accepts only canonical RLP up to 128 KiB. ERC-20 interpretation covers `transfer`, `transferFrom`, and `approve`. A policy checks chain ID, recipient, value, fee, and contract-call rules before signing.

### Signing

`Signer` accepts only typed payloads, never raw bytes. Each payload type carries its own signing domain, so a transaction cannot be signed as a message or the other way around. The exception is `unchecked-prehash`, which signs any 32-byte digest. External and hardware signers implement the same trait; the private key never has to leave them.

### Wallet profile `eth-bip44-v1`

| Parameter | Value |
| --- | --- |
| Mnemonic | BIP-39, English; imports 12 or 24 words, generates 24 words; optional passphrase (ASCII only without `nfkd`) |
| Derivation | BIP-32, secp256k1 |
| Path | `m/44'/60'/0'/0/{index}` |
| Address | Keccak-256 of the uncompressed public key, last 20 bytes, EIP-55 |
| Network | Explicit chain ID on every signing operation, no default |

### Composition by role

```toml
# Watch-only, or integration with an external signer
sigroot-eth = { version = "0.1", default-features = false }

# Online coordinator
sigroot-eth = { version = "0.1", default-features = false, features = ["verify"] }

# Offline signer
sigroot-eth = { version = "0.1", default-features = false, features = ["mnemonic"] }
```

### Offline signing example

`examples/offline_signer.rs` walks through one public-data API demo: build an EIP-1559 transfer, check an explicit policy, sign, verify, and round-trip the encoding. It uses a well-known BIP-39 test mnemonic and is not a wallet.

```sh
cargo run -p sigroot-eth --example offline_signer --features mnemonic
```

## Development

```sh
cargo install --locked taplo-cli --version 0.10.0
lefthook install
```

Tests check sigroot against unmodified upstream test vectors, mainnet transactions, and independent implementations (libsecp256k1, tiny-keccak, Parity `rlp`). Dependency audits are tracked with `cargo vet`:

```sh
cargo install --locked cargo-vet --version 0.10.3
cargo vet
```

## License

[MIT](LICENSE). Copyright (c) 2026 aletheia-labs.
