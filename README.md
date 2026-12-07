# sigroot

A modular Rust wallet core for offline signing and multichain self-custody.

> **Status: pre-alpha.** Not audited, not for use with real assets.

See [SECURITY.md](SECURITY.md) for how to report problems and what is out of scope.

## Vision

sigroot is a minimal Rust library for building secure cryptocurrency wallets. Its purpose is to provide a small, understandable, and verifiable foundation for key management, address handling, transaction authorization, and offline signing.

The first practical use case is a personal wallet application running on a dedicated, hardened computer. The library should also be useful to independent developers building desktop wallets, cold-wallet tools, hardware signers, and other security-sensitive applications.

Today nothing can be trusted by default: not dependencies, not toolchains, not build pipelines, not hosts, and not the code itself. The only realistic path to something truly secure is radical minimalism, simplicity, and strong verification on many independent levels. Every line of code, every dependency, and every feature must justify its existence, and every claim must be backed by evidence for the exact operation and configuration it covers.

## Principles

- **No keys or elliptic-curve code by default.** Key handling and its cryptographic dependencies are opted into by name; the base of each chain crate needs only hash functions.
- **A feature exists only where it gates a dependency or a risky capability.** Everything else is always compiled, and the linker drops what is not used.
- **`no_std` and size are priorities.** See below.
- **No runtime baggage.** No network, filesystem, database, UI, async runtime, or global state. The host supplies entropy, storage, transport, and display.
- **Established cryptography only.** sigroot composes reviewed implementations; it does not implement its own primitives.
- **Refuse rather than guess.** Unsupported profiles, networks, or transaction types are errors, never a silent fallback.

## `no_std` and size

Every crate is unconditionally `#![no_std]`. All functionality works without an allocator, except Unicode passphrases (`nfkd`), which link `alloc`. In the chain crates, `std` only adds `OsEntropy`.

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
| `sigroot-btc` | Bitcoin: recipient addresses, transactions, policy, P2WPKH and Taproot signing. |

```text
sigroot-eth        sigroot-btc
     │    ╲        ╱    │
     │   sigroot-hd     │        only with `mnemonic`
     │        │         │
     └── sigroot-core ──┘
```

How the library is split across chains:

- **One crate per chain.** A chain's code and dependencies never enter another chain's build: `sigroot-eth` does not compile RIPEMD-160, and `sigroot-btc` does not compile Keccak.
- **One signer trait per chain, nothing shared in `sigroot-core`.** An Ethereum signer takes one typed payload and returns one signature. A Bitcoin signer takes a whole transaction with its policy and returns the witnesses of every input. The only interface common to both would be "sign these 32 bytes", which is what typed payloads exist to avoid.
- **Each chain crate handles secp256k1 keys itself.** This duplicates a few dozen lines, which today costs less than designing and maintaining a shared key API. It does not isolate `k256` features: an application that uses both chains gets their union either way.
- **Wallet profiles are named `<chain>-<scheme>-v<n>`.** A change after which the same words yield different keys requires a new identifier.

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

## Bitcoin

Mainnet only. The application builds the transaction: coin selection, fee estimation, and fetching UTXOs are on its side.

### Features of `sigroot-btc`

| Feature | Provides | Implies | Dependencies |
| --- | --- | --- | --- |
| *(none)* | Recipient addresses, transaction, both signing hashes, policy. | | `sha2`, `ripemd` |
| `p2wpkh` | Profile `btc-bip84-v1` with ECDSA signing. | `mnemonic` | `k256`, `hmac` |
| `taproot` | Profile `btc-bip86-v1` with Schnorr signing. | `mnemonic` | `k256`, `zeroize` |
| `mnemonic` | `hd` module: BIP-39 generation and import, and the profiles of the enabled features. | | `sigroot-hd` |
| `nfkd` | Unicode passphrases. | `mnemonic` | `unicode-normalization` |
| `std` | `OsEntropy` backed by the operating system. | | `getrandom` |

Both signing hashes are in the base because they need only SHA-256; a feature gates only curve code.

### Recipient addresses

`Address` is one of five mainnet types: P2PKH and P2SH (Base58Check), P2WPKH and P2WSH (bech32), and P2TR (bech32m). It parses and formats text and encodes the output script.

Addresses of other networks, witness versions above 1, and version 1 programs that are not 32 bytes long are refused. BIP-350 recommends accepting the latter two so that future soft forks work; today anyone can spend coins sent to them. Public keys are not checked to be points on the curve, because the base contains no curve code.

### Transactions

`Transaction` is built from the version, the lock time, inputs that spend the account's own coins, and outputs to an `Address`. Building it checks that the amounts stay within 21 million BTC and that the outputs do not exceed the inputs. It computes the fee and the `txid`, and encodes the signed transaction (BIP-144) into a caller-provided buffer. There is no decoder.

`Bip143` computes the hash to sign for each P2WPKH input, always with `SIGHASH_ALL`. `Bip341` does the same for Taproot inputs spent by the key path, always with `SIGHASH_DEFAULT`.

### Wallet profiles `btc-bip84-v1` and `btc-bip86-v1`

Two independent profiles. All inputs of one transaction come from the same profile, and change returns to an address of that profile.

| Parameter | `btc-bip84-v1` | `btc-bip86-v1` |
| --- | --- | --- |
| Feature | `p2wpkh` | `taproot` |
| Own addresses | P2WPKH (`bc1q…`) | P2TR, key path only (`bc1p…`) |
| Path | `m/84'/0'/{account}'/{change}/{index}` | `m/86'/0'/{account}'/{change}/{index}` |
| Signature | ECDSA, low `s`, `SIGHASH_ALL` | Schnorr BIP-340 without auxiliary randomness, `SIGHASH_DEFAULT` |
| Signing hash | BIP-143 | BIP-341 |
| Mnemonic | BIP-39, English; imports 12 or 24 words, generates 24 words | same |
| Network | Mainnet | Mainnet |

Recipients for both profiles: P2PKH, P2SH, P2WPKH, P2WSH, and P2TR, as Base58, bech32, and bech32m addresses. An output target is one of these five script types, never raw script bytes.

`Signer` takes the whole transaction and its policy in one call and produces the witnesses of every input, or an error and no witness. There is no way to sign a single input. `hd::Bip84Account` and `hd::Bip86Account` are the in-memory signers of the two profiles; they derive the key of each input themselves and never expose private keys.

`Policy` holds an optional recipient list, the maximum sum sent out, the maximum absolute fee, the maximum number of inputs and outputs, and the highest change index. The last one keeps a malicious host from hiding change at a remote index of the own account, where a wallet that scans addresses in order does not find it. The policy also refuses a transaction that spends the same coin twice. An output counts as change only if it declares an index on the change branch and the signer derives the same address there; a false declaration is refused, and an own address without a declaration counts as a payment.

The fee limit is weaker in `btc-bip84-v1`. The fee is the sum of the input amounts minus the outputs, and the host supplies the input amounts. A BIP-341 hash commits to the amounts of all inputs, so a false amount invalidates every signature. A BIP-143 hash commits only to the amount of the input being signed, so in `btc-bip84-v1` the fee limit holds only if the input amounts are true or the host cannot obtain a second signature over the same transaction. Use `btc-bip86-v1` when the host is not trusted.

### Composition by role

```toml
# Watch-only, or integration with an external signer
sigroot-btc = { version = "0.1", default-features = false }

# Offline signer, Taproot
sigroot-btc = { version = "0.1", default-features = false, features = ["taproot"] }

# Offline signer, P2WPKH
sigroot-btc = { version = "0.1", default-features = false, features = ["p2wpkh"] }
```

### Offline signing example

`examples/btc_offline_signer.rs` walks through one public-data API demo: derive a `btc-bip86-v1` account, build a payment with change, sign it under an explicit policy, and encode it. It uses the mnemonic of the BIP-86 test vectors and coins that do not exist, and is not a wallet.

```sh
cargo run -p sigroot-btc --example btc_offline_signer --features taproot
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
