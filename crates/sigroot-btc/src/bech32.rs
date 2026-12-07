//! Bech32 (BIP-173) and bech32m (BIP-350).

use core::fmt;

use crate::Error;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Maximum length of an encoded string.
pub(crate) const MAX_LEN: usize = 90;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
	Bech32,
	Bech32m,
}

impl Variant {
	const fn constant(self) -> u32 {
		match self {
			Self::Bech32 => 1,
			Self::Bech32m => 0x2bc8_30a3,
		}
	}
}

#[derive(Clone, Copy)]
struct Checksum(u32);

impl Checksum {
	/// State after the human-readable part, which must be lowercase.
	fn new(hrp: impl Iterator<Item = u8> + Clone) -> Self {
		let mut checksum = Self(1);
		hrp.clone().for_each(|c| checksum.push(c >> 5));
		checksum.push(0);
		hrp.for_each(|c| checksum.push(c & 31));
		checksum
	}

	fn push(&mut self, value: u8) {
		let top = self.0 >> 25;
		self.0 = ((self.0 & 0x01ff_ffff) << 5) ^ u32::from(value);
		for (bit, generator) in [
			(1, 0x3b6a_57b2),
			(2, 0x2650_8e6d),
			(4, 0x1ea1_19fa),
			(8, 0x3d42_33dd),
			(16, 0x2a14_62b3),
		] {
			if top & bit != 0 {
				self.0 ^= generator;
			}
		}
	}
}

/// Verifies `s` and returns its human-readable part in the original case, and its 5-bit data
/// values without the checksum, written to `buf`.
pub(crate) fn decode<'a>(
	s: &'a str,
	buf: &'a mut [u8; MAX_LEN],
) -> Result<(&'a str, &'a [u8], Variant), Error> {
	if s.len() > MAX_LEN {
		return Err(Error::InvalidEncoding);
	}
	let lower = s.bytes().any(|c| c.is_ascii_lowercase());
	let upper = s.bytes().any(|c| c.is_ascii_uppercase());
	if (lower && upper) || !s.bytes().all(|c| matches!(c, 33..=126)) {
		return Err(Error::InvalidEncoding);
	}
	let (hrp, data) = s.rsplit_once('1').ok_or(Error::InvalidEncoding)?;
	if hrp.is_empty() {
		return Err(Error::InvalidEncoding);
	}
	let values = buf.get_mut(..data.len()).ok_or(Error::InvalidEncoding)?;
	let mut checksum = Checksum::new(hrp.bytes().map(|c| c.to_ascii_lowercase()));
	for (out, c) in values.iter_mut().zip(data.bytes()) {
		let (_, value) = CHARSET
			.iter()
			.zip(0_u8..)
			.find(|(a, _)| **a == c.to_ascii_lowercase())
			.ok_or(Error::InvalidEncoding)?;
		*out = value;
		checksum.push(value);
	}
	let (values, _) = values.split_last_chunk::<6>().ok_or(Error::InvalidEncoding)?;
	let variant = [Variant::Bech32, Variant::Bech32m]
		.into_iter()
		.find(|variant| variant.constant() == checksum.0)
		.ok_or(Error::InvalidChecksum)?;
	Ok((hrp, values, variant))
}

/// Writes `values`, each below 32, under the lowercase `hrp`.
pub(crate) fn encode(
	w: &mut dyn fmt::Write,
	hrp: &str,
	values: impl Iterator<Item = u8>,
	variant: Variant,
) -> fmt::Result {
	let mut checksum = Checksum::new(hrp.bytes());
	w.write_str(hrp)?;
	w.write_char('1')?;
	for value in values {
		checksum.push(value);
		write_value(w, value)?;
	}
	(0..6).for_each(|_| checksum.push(0));
	let sum = checksum.0 ^ variant.constant();
	for shifted in [sum >> 25, sum >> 20, sum >> 15, sum >> 10, sum >> 5, sum] {
		let [low, ..] = shifted.to_le_bytes();
		write_value(w, low & 31)?;
	}
	Ok(())
}

fn write_value(w: &mut dyn fmt::Write, value: u8) -> fmt::Result {
	w.write_char(char::from(*CHARSET.get(usize::from(value)).ok_or(fmt::Error)?))
}

/// Regroups bytes into 5-bit values, padded with zero bits.
pub(crate) fn to_values(bytes: &[u8]) -> impl Iterator<Item = u8> {
	let mut bits = bytes.iter().flat_map(|b| [128, 64, 32, 16, 8, 4, 2, 1].map(|m| b & m != 0));
	core::iter::from_fn(move || {
		let first = u8::from(bits.next()?);
		Some((0..4).fold(first, |value, _| (value << 1) | u8::from(bits.next().unwrap_or(false))))
	})
}

/// Regroups 5-bit values into exactly `N` bytes.
pub(crate) fn to_bytes<const N: usize>(values: &[u8]) -> Result<[u8; N], Error> {
	let mut bits = values.iter().flat_map(|v| [16, 8, 4, 2, 1].map(|m| v & m != 0));
	let mut out = [0_u8; N];
	for byte in &mut out {
		for _ in 0..8 {
			*byte = (*byte << 1) | u8::from(bits.next().ok_or(Error::InvalidEncoding)?);
		}
	}
	// Rejects nonzero padding and any other length.
	if to_values(&out).eq(values.iter().copied()) { Ok(out) } else { Err(Error::InvalidEncoding) }
}

#[cfg(test)]
mod tests {
	extern crate alloc;

	use alloc::string::String;
	use alloc::vec::Vec;

	use super::{Error, MAX_LEN, Variant, decode, encode, to_bytes};

	const BIP173: &str = include_str!("../tests/data/bip-0173.mediawiki");
	const BIP350: &str = include_str!("../tests/data/bip-0350.mediawiki");

	/// Strings of the list that follows `heading`, with `0x..` affixes resolved.
	fn list(spec: &str, heading: &str) -> Vec<String> {
		let (_, rest) = spec.split_once(heading).unwrap_or_default();
		rest.lines()
			.skip_while(|line| !line.starts_with("* "))
			.map_while(|line| line.strip_prefix("* "))
			.map(string)
			.collect()
	}

	fn string(item: &str) -> String {
		let (before, rest) = item.split_once("<tt>").unwrap_or_default();
		let (text, after) = rest.split_once("</tt>").unwrap_or_default();
		let affix = |s: &str| {
			let hex = s.split_once("0x").and_then(|(_, hex)| hex.get(..2));
			hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()).map(char::from)
		};
		let suffix = after.strip_prefix(" + ").and_then(affix);
		affix(before).into_iter().chain(text.chars()).chain(suffix).collect()
	}

	#[test]
	fn valid_strings() -> Result<(), Error> {
		for (spec, heading, expected) in [
			(BIP173, "The following strings are valid Bech32:", Variant::Bech32),
			(BIP350, "The following strings are valid Bech32m:", Variant::Bech32m),
		] {
			let strings = list(spec, heading);
			assert_eq!(strings.len(), 7);
			for s in strings {
				let mut buf = [0; MAX_LEN];
				let (hrp, values, variant) = decode(&s, &mut buf)?;
				assert_eq!(variant, expected, "{s}");
				let mut encoded = String::new();
				let hrp = hrp.to_ascii_lowercase();
				assert_eq!(encode(&mut encoded, &hrp, values.iter().copied(), variant), Ok(()));
				assert_eq!(encoded, s.to_ascii_lowercase());
			}
		}
		Ok(())
	}

	#[test]
	fn invalid_strings() {
		for (spec, heading, count) in [
			(BIP173, "The following string are not valid Bech32 (with reason for invalidity):", 12),
			(
				BIP350,
				"The following string are not valid Bech32m (with reason for invalidity):",
				14,
			),
		] {
			let strings = list(spec, heading);
			assert_eq!(strings.len(), count);
			for s in strings {
				let expected = match s.as_str() {
					"A1G7SGD8" | "M1VUXWEZ" => Error::InvalidChecksum,
					_ => Error::InvalidEncoding,
				};
				assert_eq!(decode(&s, &mut [0; MAX_LEN]).err(), Some(expected), "{s:?}");
			}
		}
	}

	/// Padding vectors use test network prefixes, which `Address::parse` refuses earlier.
	#[test]
	fn invalid_padding() -> Result<(), Error> {
		let mut seen = 0_u8;
		for s in
			list(BIP173, "The following list gives invalid segwit addresses and the reason for")
				.into_iter()
				.chain(list(
					BIP350,
					"The following list gives invalid segwit addresses and the reason for",
				))
				.filter(|s| s.ends_with("f3pjxtptv") || s.ends_with("vpggkg4j"))
		{
			let mut buf = [0; MAX_LEN];
			let (_, values, _) = decode(&s, &mut buf)?;
			let program = values.get(1..).unwrap_or_default();
			assert_eq!(program.len(), 52);
			assert_eq!(to_bytes::<32>(program), Err(Error::InvalidEncoding), "{s}");
			seen = seen.saturating_add(1);
		}
		assert_eq!(seen, 2);
		Ok(())
	}
}
