//! Wallet profile `eth-bip44-v1`: BIP-32 secp256k1 keys at `m/44'/60'/0'/0/{index}`.

use sigroot_hd::{DerivationPath, ExtendedPrivateKey, HARDENED};
pub use sigroot_hd::{Mnemonic, Seed, WordCount};

use crate::{Entropy, Error, SigningKey};

/// Profile identifier.
pub const PROFILE: &str = "eth-bip44-v1";

/// Derives the key at `m/44'/60'/0'/0/{index}`.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] for a hardened `index`, and [`Error::InvalidDerivation`] if the
/// seed produces no valid key.
pub fn derive(seed: &Seed, index: u32) -> Result<SigningKey, Error> {
	if index >= HARDENED {
		return Err(Error::Unsupported);
	}
	let path = DerivationPath::new(&[44 | HARDENED, 60 | HARDENED, HARDENED, 0, index])?;
	let key = ExtendedPrivateKey::from_seed(seed.expose())?.derive_path(&path)?;
	SigningKey::from_secret(key.private_key())
}

/// Generates a 24-word mnemonic, the only length this profile generates.
///
/// # Errors
///
/// Returns [`Error::Entropy`] if the entropy source fails.
pub fn generate_mnemonic(entropy: &mut impl Entropy) -> Result<Mnemonic, Error> {
	Mnemonic::generate(WordCount::W24, entropy)
}

/// Derives the key at `m/44'/60'/0'/0/{index}` from a 12- or 24-word mnemonic.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] for other word counts or a hardened `index`, and the errors
/// of [`Mnemonic::to_seed`].
pub fn derive_from_mnemonic(
	mnemonic: &Mnemonic,
	passphrase: &str,
	index: u32,
) -> Result<SigningKey, Error> {
	if !matches!(mnemonic.word_count(), WordCount::W12 | WordCount::W24) {
		return Err(Error::Unsupported);
	}
	derive(&mnemonic.to_seed(passphrase)?, index)
}
