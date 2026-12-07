use crate::encode::{Counter, Sink, SliceSink, compact_size, hash, prefixed, sha256, tagged_hash};
use crate::{Address, EcdsaSignature, Error};

/// Largest amount in satoshi, for one input or output and for their sums: 21 million BTC.
pub const MAX_MONEY: u64 = 2_100_000_000_000_000;

const SIGHASH_DEFAULT: u8 = 0;
const SIGHASH_ALL: u8 = 1;

/// Transaction input that spends a coin of the signing account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
	/// Transaction that created the coin, in the byte order of the encoding. Block explorers and
	/// wallets display the reverse.
	pub txid: [u8; 32],
	/// Index of the coin among the outputs of that transaction.
	pub vout: u32,
	/// Amount of the coin in satoshi.
	pub amount: u64,
	/// Sequence number.
	pub sequence: u32,
	/// Whether the key that owns the coin is on the change branch.
	pub change: bool,
	/// Index of the key that owns the coin.
	pub index: u32,
}

/// Transaction output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
	/// Recipient.
	pub address: Address,
	/// Amount in satoshi.
	pub amount: u64,
	/// Index of `address` on the change branch if the output is change, or `None` for a payment.
	/// A signer refuses the transaction if its account has another address at this index.
	pub change: Option<u32>,
}

/// Unsigned transaction with checked amounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transaction<'a> {
	version: u32,
	lock_time: u32,
	inputs: &'a [Input],
	outputs: &'a [Output],
	fee: u64,
}

/// Proof that the owner of an input authorized the transaction.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Witness {
	/// No authorization; a transaction with such a witness cannot be encoded.
	#[default]
	Empty,
	/// Spends a P2WPKH coin.
	P2wpkh {
		/// Signature with `SIGHASH_ALL`.
		signature: EcdsaSignature,
		/// Compressed SEC1 public key.
		public_key: [u8; 33],
	},
	/// Spends a P2TR coin by its key path.
	P2tr {
		/// BIP-340 signature with `SIGHASH_DEFAULT`.
		signature: [u8; 64],
	},
}

impl<'a> Transaction<'a> {
	/// Checks the amounts and builds a transaction.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] without inputs or outputs, and [`Error::LimitExceeded`] if
	/// the inputs or the outputs add up to more than [`MAX_MONEY`], or the outputs to more than the
	/// inputs.
	pub fn new(
		version: u32,
		lock_time: u32,
		inputs: &'a [Input],
		outputs: &'a [Output],
	) -> Result<Self, Error> {
		if inputs.is_empty() || outputs.is_empty() {
			return Err(Error::InvalidLength);
		}
		let spent = total(inputs.iter().map(|input| input.amount))?;
		let sent = total(outputs.iter().map(|output| output.amount))?;
		let fee = spent.checked_sub(sent).ok_or(Error::LimitExceeded)?;
		Ok(Self { version, lock_time, inputs, outputs, fee })
	}

	/// Version.
	pub const fn version(&self) -> u32 {
		self.version
	}

	/// Lock time.
	pub const fn lock_time(&self) -> u32 {
		self.lock_time
	}

	/// Inputs.
	pub const fn inputs(&self) -> &'a [Input] {
		self.inputs
	}

	/// Outputs.
	pub const fn outputs(&self) -> &'a [Output] {
		self.outputs
	}

	/// Fee in satoshi. Only as true as the input amounts.
	pub const fn fee(&self) -> u64 {
		self.fee
	}

	/// Transaction identifier, in the byte order of the encoding. Does not depend on witnesses.
	///
	/// # Errors
	///
	/// Returns an error if the transaction cannot be encoded.
	pub fn txid(&self) -> Result<[u8; 32], Error> {
		hash(|s| {
			s.put(&self.version.to_le_bytes())?;
			self.write_body(s)?;
			s.put(&self.lock_time.to_le_bytes())
		})
	}

	/// Length of the signed encoding.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] unless there is one non-empty witness per input.
	pub fn signed_len(&self, witnesses: &[Witness]) -> Result<usize, Error> {
		let mut counter = Counter::default();
		self.write_signed(&mut counter, witnesses)?;
		Ok(counter.0)
	}

	/// Writes the signed encoding (BIP-144) into `buf` and returns its length. `witnesses` are in
	/// the order of the inputs and are not verified.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] unless there is one non-empty witness per input, and
	/// [`Error::BufferTooSmall`] if `buf` is too short.
	pub fn encode_signed(&self, witnesses: &[Witness], buf: &mut [u8]) -> Result<usize, Error> {
		let mut sink = SliceSink::new(buf);
		self.write_signed(&mut sink, witnesses)?;
		Ok(sink.len())
	}

	fn write_signed(&self, s: &mut dyn Sink, witnesses: &[Witness]) -> Result<(), Error> {
		if witnesses.len() != self.inputs.len() {
			return Err(Error::InvalidLength);
		}
		s.put(&self.version.to_le_bytes())?;
		// Marker and flag of a transaction with witnesses.
		s.put(&[0, 1])?;
		self.write_body(s)?;
		witnesses.iter().try_for_each(|witness| witness.write(s))?;
		s.put(&self.lock_time.to_le_bytes())
	}

	fn write_body(&self, s: &mut dyn Sink) -> Result<(), Error> {
		compact_size(s, self.inputs.len())?;
		for input in self.inputs {
			input.write_outpoint(s)?;
			// Empty input script.
			compact_size(s, 0)?;
			s.put(&input.sequence.to_le_bytes())?;
		}
		compact_size(s, self.outputs.len())?;
		self.write_outputs(s)
	}

	fn write_outpoints(&self, s: &mut dyn Sink) -> Result<(), Error> {
		self.inputs.iter().try_for_each(|input| input.write_outpoint(s))
	}

	fn write_sequences(&self, s: &mut dyn Sink) -> Result<(), Error> {
		self.inputs.iter().try_for_each(|input| s.put(&input.sequence.to_le_bytes()))
	}

	fn write_outputs(&self, s: &mut dyn Sink) -> Result<(), Error> {
		self.outputs.iter().try_for_each(|output| {
			s.put(&output.amount.to_le_bytes())?;
			prefixed(s, &|s| output.address.write_script(s))
		})
	}
}

/// Sum of amounts, at most [`MAX_MONEY`]. No amount can exceed a sum within the limit.
fn total(mut amounts: impl Iterator<Item = u64>) -> Result<u64, Error> {
	amounts
		.try_fold(0_u64, |sum, amount| sum.checked_add(amount).filter(|sum| *sum <= MAX_MONEY))
		.ok_or(Error::LimitExceeded)
}

impl Input {
	fn write_outpoint(&self, s: &mut dyn Sink) -> Result<(), Error> {
		s.put(&self.txid)?;
		s.put(&self.vout.to_le_bytes())
	}
}

impl Witness {
	fn write(&self, s: &mut dyn Sink) -> Result<(), Error> {
		match self {
			Self::Empty => Err(Error::InvalidLength),
			Self::P2wpkh { signature, public_key } => {
				compact_size(s, 2)?;
				prefixed(s, &|s| {
					signature.write_der(s)?;
					s.put(&[SIGHASH_ALL])
				})?;
				prefixed(s, &|s| s.put(public_key))
			},
			Self::P2tr { signature } => {
				compact_size(s, 1)?;
				// `SIGHASH_DEFAULT` adds no byte.
				prefixed(s, &|s| s.put(signature))
			},
		}
	}
}

/// BIP-143 signing hashes of a transaction, with `SIGHASH_ALL`.
///
/// The parts common to all inputs are hashed once.
#[derive(Clone, Copy, Debug)]
pub struct Bip143<'a> {
	tx: Transaction<'a>,
	outpoints: [u8; 32],
	sequences: [u8; 32],
	outputs: [u8; 32],
}

impl<'a> Bip143<'a> {
	/// Hashes the parts of `tx` common to all inputs.
	///
	/// # Errors
	///
	/// Returns an error if the transaction cannot be encoded.
	pub fn new(tx: &Transaction<'a>) -> Result<Self, Error> {
		Ok(Self {
			tx: *tx,
			outpoints: hash(|s| tx.write_outpoints(s))?,
			sequences: hash(|s| tx.write_sequences(s))?,
			outputs: hash(|s| tx.write_outputs(s))?,
		})
	}

	/// Hash to sign for the P2WPKH input at position `input`, owned by the compressed public key
	/// with HASH160 `key_hash`.
	///
	/// The hash commits to the amount of this input only, not to the amounts of the others.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] if there is no such input.
	pub fn p2wpkh(&self, input: usize, key_hash: &[u8; 20]) -> Result<[u8; 32], Error> {
		let input = self.tx.inputs.get(input).ok_or(Error::InvalidLength)?;
		hash(|s| {
			s.put(&self.tx.version.to_le_bytes())?;
			s.put(&self.outpoints)?;
			s.put(&self.sequences)?;
			input.write_outpoint(s)?;
			// A P2WPKH coin is signed as if its script were the P2PKH script of the same key.
			prefixed(s, &|s| Address::P2pkh(*key_hash).write_script(s))?;
			s.put(&input.amount.to_le_bytes())?;
			s.put(&input.sequence.to_le_bytes())?;
			s.put(&self.outputs)?;
			s.put(&self.tx.lock_time.to_le_bytes())?;
			s.put(&u32::from(SIGHASH_ALL).to_le_bytes())
		})
	}
}

/// BIP-341 signing hashes of a transaction, with `SIGHASH_DEFAULT`.
///
/// Every hash commits to the amounts and scripts of all inputs, so a false amount invalidates every
/// signature.
#[derive(Clone, Copy, Debug)]
pub struct Bip341<'a> {
	tx: Transaction<'a>,
	outpoints: [u8; 32],
	amounts: [u8; 32],
	scripts: [u8; 32],
	sequences: [u8; 32],
	outputs: [u8; 32],
}

impl<'a> Bip341<'a> {
	/// Hashes the parts of `tx` common to all inputs. `address` returns the address that holds the
	/// coin of an input.
	///
	/// # Errors
	///
	/// Returns the error of `address`, or an error if the transaction cannot be encoded.
	pub fn new(
		tx: &Transaction<'a>,
		address: impl Fn(&Input) -> Result<Address, Error>,
	) -> Result<Self, Error> {
		Ok(Self {
			tx: *tx,
			outpoints: sha256(|s| tx.write_outpoints(s))?,
			amounts: sha256(|s| {
				tx.inputs.iter().try_for_each(|input| s.put(&input.amount.to_le_bytes()))
			})?,
			scripts: sha256(|s| {
				tx.inputs.iter().try_for_each(|input| {
					let address = address(input)?;
					prefixed(s, &|s| address.write_script(s))
				})
			})?,
			sequences: sha256(|s| tx.write_sequences(s))?,
			outputs: sha256(|s| tx.write_outputs(s))?,
		})
	}

	/// Hash to sign for spending the P2TR input at position `input` by its key path.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] if there is no such input.
	pub fn key_path(&self, input: usize) -> Result<[u8; 32], Error> {
		if input >= self.tx.inputs.len() {
			return Err(Error::InvalidLength);
		}
		let position = u32::try_from(input).map_err(|_| Error::LimitExceeded)?;
		tagged_hash(b"TapSighash", |s| {
			// Epoch, then the hash type.
			s.put(&[0, SIGHASH_DEFAULT])?;
			s.put(&self.tx.version.to_le_bytes())?;
			s.put(&self.tx.lock_time.to_le_bytes())?;
			s.put(&self.outpoints)?;
			s.put(&self.amounts)?;
			s.put(&self.scripts)?;
			s.put(&self.sequences)?;
			s.put(&self.outputs)?;
			// Key path without an annex.
			s.put(&[0])?;
			s.put(&position.to_le_bytes())
		})
	}
}

#[cfg(test)]
mod tests {
	extern crate alloc;

	use alloc::vec::Vec;

	use super::{Bip341, Input, Output, Transaction};
	use crate::vectors::{hex, input, key_path_spending, values};
	use crate::{Address, Error};

	fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
		bytes.try_into().map_err(|_| Error::InvalidLength)
	}

	/// One output of the vector has a script that `Address` cannot express, so the hash of the
	/// outputs is taken from the vector. Everything else is computed.
	#[test]
	fn bip341_vector() -> Result<(), Error> {
		let text = key_path_spending();
		let raw = hex(values(text, "rawUnsignedTx").first().unwrap_or(&""));
		let amounts = values(text, "amountSats");
		let scripts: Vec<_> = values(text, "scriptPubKey").into_iter().take(9).map(hex).collect();
		assert_eq!((raw.get(4), amounts.len(), scripts.len()), (Some(&9), 9, 9));

		let inputs = raw
			.get(5..)
			.unwrap_or_default()
			.as_chunks::<41>()
			.0
			.iter()
			.zip(amounts)
			.zip(0..)
			.map(|((raw, amount), index)| {
				let (txid, rest) = raw.split_first_chunk::<32>().ok_or(Error::InvalidLength)?;
				let (vout, rest) = rest.split_first_chunk::<4>().ok_or(Error::InvalidLength)?;
				let (_, sequence) = rest.split_first().ok_or(Error::InvalidLength)?;
				Ok(Input {
					txid: *txid,
					vout: u32::from_le_bytes(*vout),
					amount: amount.parse().map_err(|_| Error::InvalidEncoding)?,
					sequence: u32::from_le_bytes(array(sequence)?),
					change: false,
					index,
				})
			})
			.collect::<Result<Vec<_>, Error>>()?;
		let outputs = [Output { address: Address::P2tr([0; 32]), amount: 0, change: None }];
		let version = u32::from_le_bytes(array(raw.get(..4).unwrap_or_default())?);
		let lock_time = raw.last_chunk().copied().map(u32::from_le_bytes).unwrap_or_default();
		let tx = Transaction::new(version, lock_time, &inputs, &outputs)?;

		let mut hashes = Bip341::new(&tx, |input| {
			let script = scripts.iter().zip(0..).find(|(_, index)| *index == input.index);
			match script.map(|(script, _)| script.as_slice()) {
				Some([0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac]) => Ok(Address::P2pkh(array(hash)?)),
				Some([0x00, 0x14, hash @ ..]) => Ok(Address::P2wpkh(array(hash)?)),
				Some([0x51, 0x20, key @ ..]) => Ok(Address::P2tr(array(key)?)),
				_ => Err(Error::Unsupported),
			}
		})?;
		let expected = |name| hex(values(text, name).first().unwrap_or(&""));
		assert_eq!(hashes.outpoints.as_slice(), expected("hashPrevouts"));
		assert_eq!(hashes.amounts.as_slice(), expected("hashAmounts"));
		assert_eq!(hashes.scripts.as_slice(), expected("hashScriptPubkeys"));
		assert_eq!(hashes.sequences.as_slice(), expected("hashSequences"));

		// The only input signed with `SIGHASH_DEFAULT`.
		hashes.outputs = array(&expected("hashOutputs"))?;
		let vector = input(4);
		assert_eq!(values(vector, "hashType").first(), Some(&"0"));
		let hash = values(vector, "sigHash").first().copied().map(hex);
		assert_eq!(Some(hashes.key_path(4)?.to_vec()), hash);
		Ok(())
	}
}
