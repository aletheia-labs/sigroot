//! The `keyPathSpending` vectors of BIP-341.

extern crate alloc;

use alloc::vec::Vec;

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

pub(crate) fn hex(s: &str) -> Vec<u8> {
	let digit = |c: &u8| char::from(*c).to_digit(16).and_then(|d| u8::try_from(d).ok());
	let pairs = s.as_bytes().as_chunks::<2>().0.iter();
	pairs.filter_map(|[high, low]| Some((digit(high)? << 4) | digit(low)?)).collect()
}
