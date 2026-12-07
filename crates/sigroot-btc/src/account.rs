//! What the accounts of all wallet profiles have in common.

use sigroot_hd::{ExtendedPrivateKey, HARDENED, Mnemonic, Seed, WordCount};

use crate::{Address, Error, Input, Policy, SignError, Transaction, Witness};

/// Private key at `m/{purpose}'/0'/{account}'`.
pub(crate) struct Account(ExtendedPrivateKey);

impl Account {
	pub(crate) fn from_seed(seed: &Seed, purpose: u32, account: u32) -> Result<Self, Error> {
		if account >= HARDENED {
			return Err(Error::Unsupported);
		}
		let path = [purpose | HARDENED, HARDENED, account | HARDENED];
		ExtendedPrivateKey::from_seed(seed.expose())?.derive_path(&path).map(Self)
	}

	pub(crate) fn from_mnemonic(
		mnemonic: &Mnemonic,
		passphrase: &str,
		purpose: u32,
		account: u32,
	) -> Result<Self, Error> {
		if !matches!(mnemonic.word_count(), WordCount::W12 | WordCount::W24) {
			return Err(Error::Unsupported);
		}
		Self::from_seed(&mnemonic.to_seed(passphrase)?, purpose, account)
	}

	/// Private key at `{change}/{index}` of the account.
	pub(crate) fn derive(&self, change: bool, index: u32) -> Result<ExtendedPrivateKey, Error> {
		if index >= HARDENED {
			return Err(Error::Unsupported);
		}
		self.0.derive_path(&[u32::from(change), index])
	}
}

/// Everything that has to pass before signing. Leaves every witness empty.
pub(crate) fn prepare(
	tx: &Transaction<'_>,
	policy: &Policy<'_>,
	witnesses: &mut [Witness],
	change_address: impl Fn(u32) -> Result<Address, Error>,
) -> Result<(), SignError> {
	witnesses.fill(Witness::Empty);
	if witnesses.len() != tx.inputs().len() {
		return Err(Error::InvalidLength.into());
	}
	policy.check(tx, change_address)
}

/// Signs every input, or leaves every witness empty.
pub(crate) fn sign_inputs(
	tx: &Transaction<'_>,
	witnesses: &mut [Witness],
	sign: impl Fn(usize, &Input) -> Result<Witness, Error>,
) -> Result<(), SignError> {
	let mut inputs = tx.inputs().iter().zip(witnesses.iter_mut()).enumerate();
	let result = inputs.try_for_each(|(position, (input, witness))| {
		*witness = sign(position, input)?;
		Ok(())
	});
	if result.is_err() {
		witnesses.fill(Witness::Empty);
	}
	result
}
