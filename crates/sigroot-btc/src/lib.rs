//! Bitcoin addresses, transactions, policy, and offline signing for sigroot.

#![no_std]

mod address;
mod base58;
mod bech32;
mod hash;

pub use address::{Address, MAX_SCRIPT_LEN};
#[cfg(feature = "std")]
pub use sigroot_core::OsEntropy;
pub use sigroot_core::{Entropy, Error, Secret};
