//! The `keyPathSpending` vectors of BIP-341.

extern crate alloc;

use alloc::vec::Vec;

use crate::Error;

const JSON: &str = include_str!("../tests/data/bip-0341-wallet-test-vectors.json");

/// Text from `"keyPathSpending"` on.
pub(crate) fn key_path_spending() -> &'static str {
	JSON.split_once("\"keyPathSpending\"").unwrap_or_default().1
}

/// The part of [`key_path_spending`] about the input at `index`.
pub(crate) fn input(index: usize) -> &'static str {
	let after = key_path_spending().split("\"txinIndex\": ").skip(1);
	after
		.filter_map(|text| text.split_once(','))
		.find(|(number, _)| number.parse() == Ok(index))
		.unwrap_or_default()
		.1
}

/// All values of `key`, without quotes.
pub(crate) fn values<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
	text.split('"')
		.zip(text.split('"').skip(1).zip(text.split('"').skip(2)))
		.filter(|(name, _)| *name == key)
		.map(|(_, (colon, value))| match colon.trim_matches([':', ' ']) {
			"" => value,
			number => number.split([',', '\n']).next().unwrap_or_default(),
		})
		.collect()
}

/// Bytes of the first value of `key`.
pub(crate) fn bytes(text: &str, key: &str) -> Result<Vec<u8>, Error> {
	hex(values(text, key).first().ok_or(Error::InvalidEncoding)?)
}

pub(crate) fn hex(s: &str) -> Result<Vec<u8>, Error> {
	let digit = |c: &u8| {
		let digit = char::from(*c).to_digit(16).and_then(|d| u8::try_from(d).ok());
		digit.ok_or(Error::InvalidEncoding)
	};
	let (pairs, rest) = s.as_bytes().as_chunks::<2>();
	if !rest.is_empty() {
		return Err(Error::InvalidLength);
	}
	pairs.iter().map(|[high, low]| Ok((digit(high)? << 4) | digit(low)?)).collect()
}

#[test]
fn hex_rejects_invalid_digits() {
	assert_eq!(hex("00fF"), Ok([0x00, 0xff].into()));
	for s in ["0g", "g0", "+1", " 1", "00zz00"] {
		assert_eq!(hex(s), Err(Error::InvalidEncoding), "{s}");
	}
}

#[test]
fn hex_rejects_odd_length() {
	for s in ["0", "001"] {
		assert_eq!(hex(s), Err(Error::InvalidLength), "{s}");
	}
}
