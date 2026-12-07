//! Wallet profiles: accounts derived from a BIP-39 mnemonic.

pub use sigroot_hd::{Mnemonic, Seed, WordCount};

#[cfg(feature = "p2wpkh")]
pub use crate::bip84::Bip84Account;
#[cfg(feature = "taproot")]
pub use crate::bip86::Bip86Account;
use crate::{Entropy, Error};

/// Generates a 24-word mnemonic, the only length the profiles generate.
///
/// # Errors
///
/// Returns [`Error::Entropy`] if the entropy source fails.
pub fn generate_mnemonic(entropy: &mut impl Entropy) -> Result<Mnemonic, Error> {
	Mnemonic::generate(WordCount::W24, entropy)
}
