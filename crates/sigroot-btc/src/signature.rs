use crate::Error;
use crate::encode::{Sink, prefixed};

const ORDER: [u8; 32] = [
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
	0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
const HALF_ORDER: [u8; 32] = [
	0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// ECDSA secp256k1 signature with low `s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
	r: [u8; 32],
	s: [u8; 32],
}

impl EcdsaSignature {
	/// Validates big-endian signature components.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidSignature`] unless `0 < r < n` and `0 < s <= n / 2`.
	pub fn new(r: [u8; 32], s: [u8; 32]) -> Result<Self, Error> {
		let zero = [0; 32];
		if r == zero || r >= ORDER || s == zero || s > HALF_ORDER {
			return Err(Error::InvalidSignature);
		}
		Ok(Self { r, s })
	}

	/// `r`, big-endian.
	pub const fn r(&self) -> &[u8; 32] {
		&self.r
	}

	/// `s`, big-endian.
	pub const fn s(&self) -> &[u8; 32] {
		&self.s
	}

	/// Writes the DER encoding, a sequence of two integers.
	pub(crate) fn write_der(&self, sink: &mut dyn Sink) -> Result<(), Error> {
		sink.put(&[0x30])?;
		// At most 70 bytes; below 128, DER lengths equal compact sizes.
		prefixed(sink, &|sink| {
			integer(sink, &self.r)?;
			integer(sink, &self.s)
		})
	}
}

fn integer(sink: &mut dyn Sink, be: &[u8; 32]) -> Result<(), Error> {
	sink.put(&[0x02])?;
	prefixed(sink, &|sink| {
		let mut digits = be.as_slice();
		while let [0, rest @ ..] = digits {
			digits = rest;
		}
		// A set top bit would mean a negative number.
		if digits.first().is_some_and(|&b| b >= 0x80) {
			sink.put(&[0])?;
		}
		sink.put(digits)
	})
}
