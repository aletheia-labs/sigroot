//! Ethereum addresses, keys, transactions, and offline signing for sigroot.

#![no_std]

macro_rules! impl_tx {
	($ty:ident) => {
		impl<'a> $ty<'a> {
			/// Hash signed for this transaction.
			///
			/// # Errors
			///
			/// Returns an error if the transaction cannot be encoded.
			pub fn signing_hash(&self) -> Result<[u8; 32], crate::Error> {
				let mut hasher = crate::keccak::Keccak::new();
				self.write_unsigned(&mut hasher)?;
				Ok(hasher.finalize())
			}

			/// Length of the unsigned encoding.
			///
			/// # Errors
			///
			/// Returns an error if the transaction cannot be encoded.
			pub fn unsigned_len(&self) -> Result<usize, crate::Error> {
				let mut counter = crate::rlp::Counter::default();
				self.write_unsigned(&mut counter)?;
				Ok(counter.len())
			}

			/// Writes the unsigned encoding into `buf` and returns its length.
			///
			/// # Errors
			///
			/// Returns [`crate::Error::BufferTooSmall`] if `buf` is too short.
			pub fn encode_unsigned(&self, buf: &mut [u8]) -> Result<usize, crate::Error> {
				let mut sink = crate::rlp::SliceSink::new(buf);
				self.write_unsigned(&mut sink)?;
				Ok(sink.len())
			}

			/// Decodes a canonical unsigned encoding.
			///
			/// # Errors
			///
			/// Returns [`crate::Error::LimitExceeded`] above [`crate::MAX_TX_LEN`],
			/// [`crate::Error::Unsupported`] for another transaction type, and
			/// [`crate::Error::InvalidEncoding`] for malformed or non-canonical input.
			pub fn decode_unsigned(bytes: &'a [u8]) -> Result<Self, crate::Error> {
				crate::transaction::check_len(bytes)?;
				Self::read_unsigned(bytes)
			}

			/// Length of the signed encoding.
			///
			/// # Errors
			///
			/// Returns an error if the transaction cannot be encoded.
			pub fn signed_len(&self, signature: &crate::Signature) -> Result<usize, crate::Error> {
				let mut counter = crate::rlp::Counter::default();
				self.write_signed(signature, &mut counter)?;
				Ok(counter.len())
			}

			/// Writes the signed encoding into `buf` and returns its length.
			///
			/// # Errors
			///
			/// Returns [`crate::Error::BufferTooSmall`] if `buf` is too short.
			pub fn encode_signed(
				&self,
				signature: &crate::Signature,
				buf: &mut [u8],
			) -> Result<usize, crate::Error> {
				let mut sink = crate::rlp::SliceSink::new(buf);
				self.write_signed(signature, &mut sink)?;
				Ok(sink.len())
			}

			/// Decodes a canonical signed encoding.
			///
			/// # Errors
			///
			/// As [`Self::decode_unsigned`], plus [`crate::Error::InvalidSignature`] for an
			/// invalid signature.
			pub fn decode_signed(
				bytes: &'a [u8],
			) -> Result<(Self, crate::Signature), crate::Error> {
				crate::transaction::check_len(bytes)?;
				Self::read_signed(bytes)
			}
		}
	};
}

mod access_list;
mod address;
mod chain;
mod eip1559;
mod eip191;
mod eip2930;
mod erc20;
#[cfg(feature = "mnemonic")]
pub mod hd;
mod keccak;
#[cfg(feature = "keys")]
mod keys;
mod legacy;
mod policy;
#[cfg(feature = "verify")]
mod pubkey;
mod rlp;
mod signature;
mod transaction;
mod uint;

pub use access_list::{AccessList, AccessListItem, AccessListIter, StorageKeys};
pub use address::Address;
pub use chain::ChainId;
pub use eip191::PersonalMessage;
pub use eip1559::Eip1559Tx;
pub use eip2930::Eip2930Tx;
pub use erc20::Erc20Call;
#[cfg(feature = "keys")]
pub use keys::SigningKey;
pub use legacy::LegacyTx;
pub use policy::{Calls, Policy, Violation};
#[cfg(feature = "verify")]
pub use pubkey::PublicKey;
#[cfg(feature = "unchecked-prehash")]
pub use signature::UncheckedPrehash;
pub use signature::{Payload, Signature, Signer};
#[cfg(feature = "std")]
pub use sigroot_core::OsEntropy;
pub use sigroot_core::{Entropy, Error, Secret};
pub use transaction::{MAX_TX_LEN, Transaction};
pub use uint::U256;
