use core::fmt;

use k256::elliptic_curve::ff::PrimeField;
use k256::schnorr::SigningKey;
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::{NonZeroScalar, Scalar};
use sigroot_hd::{Mnemonic, Seed};
use zeroize::Zeroizing;

use crate::account::{Account, prepare, sign_inputs};
use crate::encode::tagged_hash;
use crate::{Address, Bip341, Error, Policy, SignError, Signer, Transaction, Witness};

/// Account of wallet profile `btc-bip86-v1`: Taproot keys without a script tree at
/// `m/86'/0'/{account}'/{change}/{index}`.
pub struct Bip86Account(Account);

impl Bip86Account {
	/// Profile identifier.
	pub const PROFILE: &str = "btc-bip86-v1";

	/// Derives the account from a seed.
	///
	/// # Errors
	///
	/// Returns [`Error::Unsupported`] for a hardened `account`, and [`Error::InvalidDerivation`] if
	/// the seed produces no valid key.
	pub fn from_seed(seed: &Seed, account: u32) -> Result<Self, Error> {
		Account::from_seed(seed, 86, account).map(Self)
	}

	/// Derives the account from a 12- or 24-word mnemonic.
	///
	/// # Errors
	///
	/// Returns [`Error::Unsupported`] for other word counts, and the errors of
	/// [`Mnemonic::to_seed`] and [`Self::from_seed`].
	pub fn from_mnemonic(
		mnemonic: &Mnemonic,
		passphrase: &str,
		account: u32,
	) -> Result<Self, Error> {
		Account::from_mnemonic(mnemonic, passphrase, 86, account).map(Self)
	}

	/// P2TR address at `index` of the receiving or the change branch.
	///
	/// # Errors
	///
	/// Returns [`Error::Unsupported`] for a hardened `index`, and [`Error::InvalidDerivation`] if
	/// the index produces no valid key.
	pub fn address(&self, change: bool, index: u32) -> Result<Address, Error> {
		Ok(Address::P2tr(self.key(change, index)?.verifying_key().to_bytes().into()))
	}

	/// Output key, which signs for the coins of the address.
	fn key(&self, change: bool, index: u32) -> Result<SigningKey, Error> {
		tweak(self.0.derive(change, index)?.private_key().expose())
	}
}

/// Output key of an internal key without a script tree (BIP-341, BIP-86).
fn tweak(internal: &[u8; 32]) -> Result<SigningKey, Error> {
	// `SigningKey` negates the scalar if needed, so that its point has an even `y`.
	let internal = SigningKey::from_slice(internal).map_err(|_| Error::InvalidKey)?;
	let public = internal.verifying_key().to_bytes();
	let tweak = tagged_hash(b"TapTweak", |s| s.put(&public))?;
	let tweak = Scalar::from_repr(tweak.into()).into_option().ok_or(Error::InvalidDerivation)?;
	#[expect(clippy::arithmetic_side_effects, reason = "scalar addition is modulo the curve order")]
	let output = Zeroizing::new(**internal.as_nonzero_scalar() + tweak);
	let output = NonZeroScalar::new(*output)
		.into_option()
		.map(Zeroizing::new)
		.ok_or(Error::InvalidDerivation)?;
	Ok(SigningKey::from(*output))
}

impl Signer for Bip86Account {
	/// Derives the key and the script of each input from its `change` and `index`. The signatures
	/// use no auxiliary randomness.
	fn sign(
		&self,
		tx: &Transaction<'_>,
		policy: &Policy<'_>,
		witnesses: &mut [Witness],
	) -> Result<(), SignError> {
		prepare(tx, policy, witnesses, |index| self.address(true, index))?;
		let hashes = Bip341::new(tx, |input| self.address(input.change, input.index))?;
		sign_inputs(tx, witnesses, |position, input| {
			let hash = hashes.key_path(position)?;
			let signature = self
				.key(input.change, input.index)?
				.sign_prehash(&hash)
				.map_err(|_| Error::InvalidSignature)?;
			Ok(Witness::P2tr { signature: signature.to_bytes() })
		})
	}
}

impl fmt::Debug for Bip86Account {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Bip86Account([REDACTED])")
	}
}

#[cfg(test)]
mod tests {
	use super::{Error, PrehashSigner, SigningKey, tweak};
	use crate::vectors::{hex, input, key_path_spending, values};

	/// The only input of the BIP-341 vectors without a script tree.
	#[test]
	fn bip341_tweak_and_signature() -> Result<(), Error> {
		let vector = input(0);
		let first = |name| hex(values(vector, name).first().unwrap_or(&""));
		assert_eq!(values(vector, "merkleRoot").first(), Some(&"null"));
		let internal = first("internalPrivkey").try_into().map_err(|_| Error::InvalidLength)?;
		let key = tweak(&internal)?;

		let script = hex(values(key_path_spending(), "scriptPubKey").first().unwrap_or(&""));
		assert_eq!(script.get(2..), Some(key.verifying_key().to_bytes().as_slice()));
		let expected =
			SigningKey::from_slice(&first("tweakedPrivkey")).map_err(|_| Error::InvalidKey)?;
		assert_eq!(key.to_bytes(), expected.to_bytes());

		let (_, witness) = vector.split_once("\"witness\"").unwrap_or_default();
		let witness = hex(witness.split('"').nth(1).unwrap_or_default());
		let signature = key.sign_prehash(&first("sigHash")).map_err(|_| Error::InvalidSignature)?;
		assert_eq!(witness.get(..64), Some(signature.to_bytes().as_slice()));
		Ok(())
	}
}
