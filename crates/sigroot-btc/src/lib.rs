//! Bitcoin addresses, transactions, policy, and offline signing for sigroot.

#![no_std]

#[cfg(any(feature = "p2wpkh", feature = "taproot"))]
mod account;
mod address;
mod base58;
mod bech32;
#[cfg(feature = "p2wpkh")]
mod bip84;
#[cfg(feature = "taproot")]
mod bip86;
mod encode;
mod hash;
#[cfg(feature = "mnemonic")]
pub mod hd;
mod policy;
mod signature;
mod signer;
mod transaction;
#[cfg(test)]
mod vectors;

pub use address::{Address, MAX_SCRIPT_LEN};
pub use policy::{Policy, Violation};
pub use signature::EcdsaSignature;
pub use signer::{SignError, Signer};
#[cfg(feature = "std")]
pub use sigroot_core::OsEntropy;
pub use sigroot_core::{Entropy, Error, Secret};
pub use transaction::{Bip143, Bip341, Input, MAX_MONEY, Output, Transaction, Witness};
