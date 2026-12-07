//! Base58Check for addresses: one version byte and a 20-byte hash.

use core::fmt;

use crate::Error;
use crate::hash::sha256d;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Version, hash, and checksum.
const BYTES: usize = 25;

/// Base58 digits needed for any value of [`BYTES`] bytes.
const DIGITS: usize = 35;

pub(crate) fn decode(s: &str) -> Result<(u8, [u8; 20]), Error> {
	if s.len() > DIGITS {
		return Err(Error::InvalidEncoding);
	}
	let mut bytes = [0_u8; BYTES];
	for c in s.bytes() {
		let (_, digit) =
			ALPHABET.iter().zip(0_u16..).find(|(a, _)| **a == c).ok_or(Error::InvalidEncoding)?;
		let mut carry = digit;
		for byte in bytes.iter_mut().rev() {
			// At most 255 * 58 + 255, so this never wraps.
			let [high, low] = u16::from(*byte).wrapping_mul(58).wrapping_add(carry).to_be_bytes();
			*byte = low;
			carry = u16::from(high);
		}
		if carry != 0 {
			return Err(Error::InvalidEncoding);
		}
	}
	// Each leading zero byte is written as one `1`; any other count is another payload length.
	let ones = s.bytes().take_while(|&c| c == b'1').count();
	if ones != leading_zeros(&bytes) {
		return Err(Error::InvalidEncoding);
	}
	let (payload, checksum) = bytes.split_last_chunk::<4>().ok_or(Error::InvalidEncoding)?;
	if !sha256d(payload).starts_with(checksum) {
		return Err(Error::InvalidChecksum);
	}
	let (&version, hash) = payload.split_first().ok_or(Error::InvalidEncoding)?;
	Ok((version, hash.try_into().map_err(|_| Error::InvalidEncoding)?))
}

pub(crate) fn encode(w: &mut dyn fmt::Write, version: u8, hash: &[u8; 20]) -> fmt::Result {
	let mut bytes = [0_u8; BYTES];
	let (payload, checksum) = bytes.split_last_chunk_mut::<4>().ok_or(fmt::Error)?;
	for (out, byte) in payload.iter_mut().zip([version].iter().chain(hash)) {
		*out = *byte;
	}
	*checksum = *sha256d(payload).first_chunk().ok_or(fmt::Error)?;

	let mut digits = [0_u8; DIGITS];
	for byte in bytes {
		let mut carry = byte;
		for digit in digits.iter_mut().rev() {
			let value = u16::from_be_bytes([*digit, carry]);
			*digit = u8::try_from(value % 58).map_err(|_| fmt::Error)?;
			carry = u8::try_from(value / 58).map_err(|_| fmt::Error)?;
		}
	}
	for _ in 0..leading_zeros(&bytes) {
		w.write_char('1')?;
	}
	for digit in digits.iter().skip(leading_zeros(&digits)) {
		w.write_char(char::from(*ALPHABET.get(usize::from(*digit)).ok_or(fmt::Error)?))?;
	}
	Ok(())
}

fn leading_zeros(bytes: &[u8]) -> usize {
	bytes.iter().take_while(|&&b| b == 0).count()
}
