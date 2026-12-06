//! Bitcoin addresses, transactions, policy, and offline signing for sigroot.

#![no_std]

#[cfg(feature = "std")]
pub use sigroot_core::OsEntropy;
pub use sigroot_core::{Entropy, Error, Secret};
