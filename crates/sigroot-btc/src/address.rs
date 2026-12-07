use core::fmt;

use crate::bech32::{self, Variant};
use crate::encode::{Sink, SliceSink};
use crate::hash::hash160;
use crate::{Error, base58};

const HRP: &str = "bc";
const P2PKH: u8 = 0;
const P2SH: u8 = 5;

/// Bitcoin mainnet address, and the only kind of target a transaction output can have.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Address {
	/// Pay to public key hash: HASH160 of a public key, Base58.
	P2pkh([u8; 20]),
	/// Pay to script hash: HASH160 of a script, Base58.
	P2sh([u8; 20]),
	/// Pay to witness public key hash: HASH160 of a compressed public key, bech32.
	P2wpkh([u8; 20]),
	/// Pay to witness script hash: SHA-256 of a script, bech32.
	P2wsh([u8; 32]),
	/// Pay to Taproot: x-only output key, bech32m. Not checked to be a point on the curve;
	/// coins sent to a key that is not are lost.
	P2tr([u8; 32]),
}

impl Address {
	/// P2WPKH address of a compressed SEC1 public key.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidKey`] unless the first byte is 2 or 3. The key is not checked to be
	/// a point on the curve.
	pub fn p2wpkh(public_key: &[u8; 33]) -> Result<Self, Error> {
		match public_key {
			[2 | 3, ..] => Ok(Self::P2wpkh(hash160(public_key))),
			_ => Err(Error::InvalidKey),
		}
	}

	/// Parses a mainnet address.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidEncoding`] for malformed input, [`Error::InvalidChecksum`] if the
	/// checksum does not match, and [`Error::Unsupported`] for other networks and for witness
	/// programs without a defined meaning.
	pub fn parse(s: &str) -> Result<Self, Error> {
		// The version bytes of mainnet (`1`, `3`) and test networks (`m`, `n`, `2`) fix the first
		// character of a Base58 address; no segwit prefix starts with any of them.
		if s.starts_with(['1', '3', 'm', 'n', '2']) {
			return match base58::decode(s)? {
				(P2PKH, hash) => Ok(Self::P2pkh(hash)),
				(P2SH, hash) => Ok(Self::P2sh(hash)),
				_ => Err(Error::Unsupported),
			};
		}
		let mut buf = [0; bech32::MAX_LEN];
		let (hrp, values, variant) = bech32::decode(s, &mut buf)?;
		if !hrp.eq_ignore_ascii_case(HRP) {
			return Err(Error::Unsupported);
		}
		Self::from_witness(values, variant)
	}

	fn from_witness(values: &[u8], variant: Variant) -> Result<Self, Error> {
		let (&version, program) = values.split_first().ok_or(Error::InvalidEncoding)?;
		let expected = match version {
			0 => Variant::Bech32,
			1..=16 => Variant::Bech32m,
			_ => return Err(Error::InvalidEncoding),
		};
		if variant != expected {
			return Err(Error::InvalidChecksum);
		}
		// 20 bytes take 32 values, 32 bytes take 52.
		match (version, program.len()) {
			(0, 32) => bech32::to_bytes(program).map(Self::P2wpkh),
			(0, 52) => bech32::to_bytes(program).map(Self::P2wsh),
			(0, _) => Err(Error::InvalidEncoding),
			(1, 52) => bech32::to_bytes(program).map(Self::P2tr),
			_ => Err(Error::Unsupported),
		}
	}

	/// Output script as opcodes before the hash or key, the hash or key, and opcodes after it.
	const fn script(&self) -> [&[u8]; 3] {
		match self {
			Self::P2pkh(hash) => [&[0x76, 0xa9, 0x14], hash, &[0x88, 0xac]],
			Self::P2sh(hash) => [&[0xa9, 0x14], hash, &[0x87]],
			Self::P2wpkh(hash) => [&[0x00, 0x14], hash, &[]],
			Self::P2wsh(hash) => [&[0x00, 0x20], hash, &[]],
			Self::P2tr(key) => [&[0x51, 0x20], key, &[]],
		}
	}

	/// Writes the output script (`scriptPubKey`) into `buf` and returns its length, at most
	/// [`MAX_SCRIPT_LEN`].
	///
	/// # Errors
	///
	/// Returns [`Error::BufferTooSmall`] if `buf` is too short.
	pub fn encode_script(&self, buf: &mut [u8]) -> Result<usize, Error> {
		let mut sink = SliceSink::new(buf);
		self.write_script(&mut sink)?;
		Ok(sink.len())
	}

	pub(crate) fn write_script(&self, s: &mut dyn Sink) -> Result<(), Error> {
		self.script().into_iter().try_for_each(|part| s.put(part))
	}
}

/// Length of the longest output script.
pub const MAX_SCRIPT_LEN: usize = 34;

impl fmt::Display for Address {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let (version, program, variant): (_, &[u8], _) = match self {
			Self::P2pkh(hash) => return base58::encode(f, P2PKH, hash),
			Self::P2sh(hash) => return base58::encode(f, P2SH, hash),
			Self::P2wpkh(hash) => (0, hash, Variant::Bech32),
			Self::P2wsh(hash) => (0, hash, Variant::Bech32),
			Self::P2tr(key) => (1, key, Variant::Bech32m),
		};
		let values = core::iter::once(version).chain(bech32::to_values(program));
		bech32::encode(f, HRP, values, variant)
	}
}

impl fmt::Debug for Address {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(self, f)
	}
}
