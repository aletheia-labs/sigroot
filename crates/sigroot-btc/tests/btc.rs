//! Bitcoin tests against unmodified upstream vectors.

use core::error::Error as StdError;

use sha2::{Digest, Sha256};
use sigroot_btc::{Address, Error, MAX_SCRIPT_LEN};

type Result<T = ()> = core::result::Result<T, Box<dyn StdError>>;

const BIP173: &str = include_str!("data/bip-0173.mediawiki");
const BIP350: &str = include_str!("data/bip-0350.mediawiki");
const KEY_IO_VALID: &str = include_str!("data/key_io_valid.json");
const KEY_IO_INVALID: &str = include_str!("data/key_io_invalid.json");

const VALID_SEGWIT: &str = "The following list gives valid segwit addresses";
const INVALID_SEGWIT: &str = "The following list gives invalid segwit addresses";

/// One mainnet address of every supported type, from `key_io_valid.json`.
const ADDRESSES: [&str; 5] = [
	"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo",
	"36j4NfKv6Akva9amjWrLG6MuSQym1GuEmm",
	"bc1qvyq0cc6rahyvsazfdje0twl7ez82ndmuac2lhv",
	"bc1qyucykdlhp62tezs0hagqury402qwhk589q80tqs5myh3rxq34nwqhkdhv7",
	"bc1p83n3au0rjylefxq2nc2xh2y4jzz4pm6zxj4mw5pagdjjr2a9f36s6jjnnu",
];

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
	let bytes: Vec<u8> = s
		.as_bytes()
		.chunks(2)
		.map(|pair| Ok(u8::from_str_radix(core::str::from_utf8(pair)?, 16)?))
		.collect::<Result<_>>()?;
	Ok(bytes.as_slice().try_into()?)
}

fn script(address: &Address) -> Result<String> {
	let mut buf = [0; MAX_SCRIPT_LEN];
	let len = address.encode_script(&mut buf)?;
	Ok(hex(buf.get(..len).ok_or("script")?))
}

fn quoted(s: &str) -> Vec<&str> {
	s.split('"').skip(1).step_by(2).collect()
}

/// Items of the bulleted list after `heading`, as the first `<tt>` string and the rest.
fn list<'a>(spec: &'a str, heading: &str) -> Result<Vec<(&'a str, &'a str)>> {
	let (_, rest) = spec.split_once(heading).ok_or("heading")?;
	rest.lines()
		.skip_while(|line| !line.starts_with("* "))
		.map_while(|line| line.strip_prefix("* <tt>"))
		.map(|item| Ok(item.split_once("</tt>: ").ok_or("item")?))
		.collect()
}

#[test]
fn sources_match_upstream() {
	for (data, hash) in [
		(BIP173, "b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543"),
		(BIP350, "94b0018abd4e674ee8ef4d13844394e43cd5803fc28895b3e5f7317fca376b3b"),
		(KEY_IO_VALID, "90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe"),
		(KEY_IO_INVALID, "c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d"),
	] {
		assert_eq!(hex(&Sha256::digest(data)), hash);
	}
}

#[test]
fn valid_segwit_addresses() -> Result {
	for (spec, count, accepted, old_checksums) in [(BIP173, 6, 1, 3), (BIP350, 8, 2, 0)] {
		let vectors = list(spec, VALID_SEGWIT)?;
		assert_eq!(vectors.len(), count);
		let mut results = Vec::new();
		for (text, rest) in vectors {
			let expected = rest.trim_start_matches("<tt>").trim_end_matches("</tt>");
			let result = Address::parse(text);
			if let Ok(address) = result {
				assert_eq!(script(&address)?, expected);
				assert_eq!(address.to_string(), text.to_ascii_lowercase());
			} else if text.starts_with("tb1") {
				assert_eq!(result, Err(Error::Unsupported), "{text}");
			}
			results.push(result);
		}
		let count = |expected| results.iter().filter(|r| **r == Err(expected)).count();
		assert_eq!(results.iter().filter(|r| r.is_ok()).count(), accepted);
		// BIP-350 replaced the checksum BIP-173 gave to witness versions above 0.
		assert_eq!(count(Error::InvalidChecksum), old_checksums);
		assert_eq!(
			count(Error::Unsupported),
			results.len().saturating_sub(accepted).saturating_sub(old_checksums)
		);
	}
	Ok(())
}

#[test]
fn invalid_segwit_addresses() -> Result {
	for (spec, count) in [(BIP173, 10), (BIP350, 15)] {
		let vectors = list(spec, INVALID_SEGWIT)?;
		assert_eq!(vectors.len(), count);
		for (text, reason) in vectors {
			let error = Address::parse(text).err();
			assert!(error.is_some(), "{text}: {reason}");
			if reason.contains("human-readable part") {
				assert_eq!(error, Some(Error::Unsupported), "{text}");
			} else if reason.starts_with("Mixed case") || reason.starts_with("Invalid character") {
				assert_eq!(error, Some(Error::InvalidEncoding), "{text}");
			}
		}
	}
	Ok(())
}

#[test]
fn bitcoin_core_valid() -> Result {
	let (mut accepted, mut other_networks, mut private_keys) = (0, 0, 0);
	for entry in KEY_IO_VALID.split("\n    ]") {
		let strings = quoted(entry);
		let [text, payload, _, chain, ..] = strings.as_slice() else { continue };
		let result = Address::parse(text);
		if entry.contains("\"isPrivkey\": true") {
			assert!(result.is_err(), "{text}");
			private_keys += 1;
		} else if *chain != "main" || payload.starts_with("52") {
			assert_eq!(result, Err(Error::Unsupported), "{text}");
			other_networks += 1;
		} else {
			let address = result?;
			assert_eq!(script(&address)?, *payload);
			assert_eq!(address.to_string(), *text);
			if entry.contains("\"tryCaseFlip\": true") {
				assert_eq!(Address::parse(&text.to_ascii_uppercase())?, address);
			}
			accepted += 1;
		}
	}
	assert_eq!((accepted, other_networks, private_keys), (12, 42, 16));
	Ok(())
}

#[test]
fn bitcoin_core_invalid() {
	let strings = quoted(KEY_IO_INVALID);
	assert_eq!(strings.len(), 70);
	for text in strings {
		assert!(Address::parse(text).is_err(), "{text}");
	}
}

#[test]
fn every_single_character_error_is_rejected() -> Result {
	for text in ADDRESSES {
		let address = Address::parse(text)?;
		for position in 0..text.len() {
			let (head, tail) = text.split_at(position);
			let rest = tail.get(1..).ok_or("ascii")?;
			assert_ne!(Address::parse(&format!("{head}{rest}")), Ok(address));
			for c in ('\0'..='\u{ff}').filter(|c| !tail.starts_with(*c)) {
				let changed = format!("{head}{c}{rest}");
				assert!(Address::parse(&changed).is_err(), "{changed:?}");
			}
		}
		for padded in [format!(" {text}"), format!("{text} "), format!("1{text}")] {
			assert!(Address::parse(&padded).is_err(), "{padded:?}");
		}
	}
	Ok(())
}

#[test]
fn base58_edge_hashes() -> Result {
	for hash in [[0; 20], [0xff; 20]] {
		for address in [Address::P2pkh(hash), Address::P2sh(hash)] {
			assert_eq!(Address::parse(&address.to_string())?, address);
		}
	}
	assert_eq!(Address::P2pkh([0; 20]).to_string(), "1111111111111111111114oLvT2");
	Ok(())
}

#[test]
fn p2wpkh_from_public_key() -> Result {
	// The key and address of the examples in BIP-173.
	let key = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
	let text = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
	assert!(BIP173.contains(key) && BIP173.contains(text));
	let mut key = unhex::<33>(key)?;
	assert_eq!(Address::p2wpkh(&key)?.to_string(), text);
	for prefix in [0, 1, 4, 5, 6, 7] {
		*key.first_mut().ok_or("key")? = prefix;
		assert_eq!(Address::p2wpkh(&key), Err(Error::InvalidKey));
	}
	Ok(())
}

#[test]
fn script_buffer_is_checked() -> Result {
	for text in ADDRESSES {
		let address = Address::parse(text)?;
		let len = address.encode_script(&mut [0; MAX_SCRIPT_LEN])?;
		assert_eq!(address.encode_script(&mut vec![0; len]), Ok(len));
		let short = len.checked_sub(1).ok_or("len")?;
		assert_eq!(address.encode_script(&mut vec![0; short]), Err(Error::BufferTooSmall));
	}
	Ok(())
}
