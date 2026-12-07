//! Bitcoin addresses, transactions, policy, and offline signing for sigroot.

#![no_std]

mod address;
mod base58;
mod bech32;
mod encode;
mod hash;
mod signature;
mod transaction;

pub use address::{Address, MAX_SCRIPT_LEN};
pub use signature::EcdsaSignature;
#[cfg(feature = "std")]
pub use sigroot_core::OsEntropy;
pub use sigroot_core::{Entropy, Error, Secret};
pub use transaction::{Bip143, Input, MAX_MONEY, Output, Transaction, Witness};
