use core::fmt;

use k256::ecdsa::SigningKey;
use sigroot_hd::{ExtendedPrivateKey, HARDENED, Mnemonic, Seed, WordCount};

use crate::hash::hash160;
use crate::{
	Address, Bip143, EcdsaSignature, Error, Input, Policy, SignError, Signer, Transaction, Witness,
};

/// Account of wallet profile `btc-bip84-v1`: P2WPKH keys at
/// `m/84'/0'/{account}'/{change}/{index}`.
pub struct Bip84Account(ExtendedPrivateKey);

impl Bip84Account {
	/// Profile identifier.
	pub const PROFILE: &str = "btc-bip84-v1";

	/// Derives the account from a seed.
	///
	/// # Errors
	///
	/// Returns [`Error::Unsupported`] for a hardened `account`, and [`Error::InvalidDerivation`] if
	/// the seed produces no valid key.
	pub fn from_seed(seed: &Seed, account: u32) -> Result<Self, Error> {
		if account >= HARDENED {
			return Err(Error::Unsupported);
		}
		let path = [84 | HARDENED, HARDENED, account | HARDENED];
		ExtendedPrivateKey::from_seed(seed.expose())?.derive_path(&path).map(Self)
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
		if !matches!(mnemonic.word_count(), WordCount::W12 | WordCount::W24) {
			return Err(Error::Unsupported);
		}
		Self::from_seed(&mnemonic.to_seed(passphrase)?, account)
	}

	/// Compressed SEC1 public key at `index` of the receiving or the change branch.
	///
	/// # Errors
	///
	/// Returns [`Error::Unsupported`] for a hardened `index`, and [`Error::InvalidDerivation`] if
	/// the index produces no valid key.
	pub fn public_key(&self, change: bool, index: u32) -> Result<[u8; 33], Error> {
		public_key(&self.key(change, index)?)
	}

	/// P2WPKH address at `index` of the receiving or the change branch.
	///
	/// # Errors
	///
	/// As [`Self::public_key`].
	pub fn address(&self, change: bool, index: u32) -> Result<Address, Error> {
		Address::p2wpkh(&self.public_key(change, index)?)
	}

	fn key(&self, change: bool, index: u32) -> Result<SigningKey, Error> {
		if index >= HARDENED {
			return Err(Error::Unsupported);
		}
		let key = self.0.derive_path(&[u32::from(change), index])?;
		SigningKey::from_slice(key.private_key().expose()).map_err(|_| Error::InvalidKey)
	}

	fn sign_input(
		&self,
		hashes: &Bip143<'_>,
		position: usize,
		input: &Input,
	) -> Result<Witness, Error> {
		let key = self.key(input.change, input.index)?;
		let public_key = public_key(&key)?;
		let hash = hashes.p2wpkh(position, &hash160(&public_key))?;
		let (signature, _) = key.sign_prehash_recoverable(&hash);
		let (r, s) = signature.split_bytes();
		Ok(Witness::P2wpkh { signature: EcdsaSignature::new(r.into(), s.into())?, public_key })
	}
}

fn public_key(key: &SigningKey) -> Result<[u8; 33], Error> {
	key.verifying_key().to_sec1_point(true).as_bytes().try_into().map_err(|_| Error::InvalidKey)
}

impl Signer for Bip84Account {
	/// Derives the key of each input from its `change` and `index`.
	fn sign(
		&self,
		tx: &Transaction<'_>,
		policy: &Policy<'_>,
		witnesses: &mut [Witness],
	) -> Result<(), SignError> {
		witnesses.fill(Witness::Empty);
		if witnesses.len() != tx.inputs().len() {
			return Err(Error::InvalidLength.into());
		}
		policy.check(tx, |index| self.address(true, index))?;
		let hashes = Bip143::new(tx)?;
		let result = tx.inputs().iter().zip(witnesses.iter_mut()).enumerate().try_for_each(
			|(position, (input, witness))| {
				*witness = self.sign_input(&hashes, position, input)?;
				Ok(())
			},
		);
		if result.is_err() {
			witnesses.fill(Witness::Empty);
		}
		result
	}
}

impl fmt::Debug for Bip84Account {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Bip84Account([REDACTED])")
	}
}
