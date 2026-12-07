//! Bitcoin tests against unmodified upstream vectors, mainnet transactions, and libsecp256k1.

use core::error::Error as StdError;

use sha2::{Digest, Sha256};
use sigroot_btc::{
	Address, Bip143, Bip341, EcdsaSignature, Error, Input, MAX_MONEY, MAX_SCRIPT_LEN, Output,
	Policy, SignError, Transaction, Violation, Witness,
};

type Result<T = ()> = core::result::Result<T, Box<dyn StdError>>;

const BIP84: &str = include_str!("data/bip-0084.mediawiki");
const BIP86: &str = include_str!("data/bip-0086.mediawiki");
const BIP143: &str = include_str!("data/bip-0143.mediawiki");
const BIP173: &str = include_str!("data/bip-0173.mediawiki");
const BIP350: &str = include_str!("data/bip-0350.mediawiki");
const BIP340: &str = include_str!("data/bip-0340-test-vectors.csv");
const BIP341: &str = include_str!("data/bip-0341-wallet-test-vectors.json");
const KEY_IO_VALID: &str = include_str!("data/key_io_valid.json");
const KEY_IO_INVALID: &str = include_str!("data/key_io_invalid.json");

/// Block height, transaction identifier, input amounts, and raw transaction on each line.
const MAINNET_P2WPKH: &str = include_str!("data/mainnet_p2wpkh.txt");

/// As [`MAINNET_P2WPKH`], with the output keys of the spent coins before the raw transaction.
const MAINNET_P2TR: &str = include_str!("data/mainnet_p2tr.txt");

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

fn unhex_vec(s: &str) -> Result<Vec<u8>> {
	s.as_bytes()
		.chunks(2)
		.map(|pair| Ok(u8::from_str_radix(core::str::from_utf8(pair)?, 16)?))
		.collect()
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
	Ok(unhex_vec(s)?.as_slice().try_into()?)
}

fn sha256d(data: &[u8]) -> [u8; 32] {
	Sha256::digest(Sha256::digest(data)).into()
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
		(BIP84, "1900feec6cafca65b8c09906ca0658d2d742b4c9b44cb15678996985b6bfe627"),
		(BIP86, "d8d01dee331da07c2562615bc1f064c1868ec3fce61184973da76d1196c7f5b0"),
		(BIP143, "62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec"),
		(BIP173, "b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543"),
		(BIP350, "94b0018abd4e674ee8ef4d13844394e43cd5803fc28895b3e5f7317fca376b3b"),
		(BIP340, "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d"),
		(BIP341, "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"),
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

/// Reads fields from the front of raw bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
	fn take(&mut self, len: usize) -> Result<&'a [u8]> {
		let (head, tail) = self.0.split_at_checked(len).ok_or("end of data")?;
		self.0 = tail;
		Ok(head)
	}

	fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
		Ok(self.take(N)?.try_into()?)
	}

	fn u32(&mut self) -> Result<u32> {
		Ok(u32::from_le_bytes(self.array()?))
	}

	fn size(&mut self) -> Result<usize> {
		match self.array()? {
			[0xfd] => Ok(u16::from_le_bytes(self.array()?).into()),
			[n @ 0..=0xfc] => Ok(n.into()),
			_ => Err("size".into()),
		}
	}

	fn item(&mut self) -> Result<&'a [u8]> {
		let len = self.size()?;
		self.take(len)
	}
}

fn address(script: &[u8]) -> Result<Address> {
	Ok(match script {
		[0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] => Address::P2pkh(hash.try_into()?),
		[0xa9, 0x14, hash @ .., 0x87] => Address::P2sh(hash.try_into()?),
		[0x00, 0x14, hash @ ..] => Address::P2wpkh(hash.try_into()?),
		[0x00, 0x20, hash @ ..] => Address::P2wsh(hash.try_into()?),
		[0x51, 0x20, key @ ..] => Address::P2tr(key.try_into()?),
		_ => return Err("script".into()),
	})
}

fn inputs(reader: &mut Reader<'_>, amounts: &[u64]) -> Result<Vec<Input>> {
	assert_eq!(reader.size()?, amounts.len());
	let input = |&amount| {
		let (txid, vout) = (reader.array()?, reader.u32()?);
		assert!(reader.item()?.is_empty());
		Ok(Input { txid, vout, amount, sequence: reader.u32()?, change: false, index: 0 })
	};
	amounts.iter().map(input).collect()
}

fn outputs(reader: &mut Reader<'_>) -> Result<Vec<Output>> {
	(0..reader.size()?)
		.map(|_| {
			let amount = u64::from_le_bytes(reader.array()?);
			Ok(Output { address: address(reader.item()?)?, amount, change: None })
		})
		.collect()
}

/// Without its `std` feature, `secp256k1::Error` does not implement `Error`.
fn text(error: secp256k1::Error) -> String {
	error.to_string()
}

/// Signature from DER followed by `SIGHASH_ALL`, parsed by libsecp256k1.
fn signature(item: &[u8]) -> Result<EcdsaSignature> {
	let (1, der) = item.split_last().ok_or("empty")? else { return Err("hash type".into()) };
	let compact = secp256k1::ecdsa::Signature::from_der(der).map_err(text)?.serialize_compact();
	let (r, s) = compact.split_first_chunk::<32>().ok_or("compact")?;
	Ok(EcdsaSignature::new(*r, s.try_into()?)?)
}

/// Verifies `signature` with libsecp256k1.
fn verify(hash: [u8; 32], signature: &EcdsaSignature, public_key: &[u8; 33]) -> Result {
	let compact = [*signature.r(), *signature.s()].concat();
	let key = secp256k1::PublicKey::from_slice(public_key).map_err(text)?;
	secp256k1::ecdsa::Signature::from_compact(&compact)
		.and_then(|signature| signature.verify(secp256k1::Message::from_digest(hash), &key))
		.map_err(text)?;
	Ok(())
}

fn key_hash(public_key: &[u8; 33]) -> Result<[u8; 20]> {
	match Address::p2wpkh(public_key)? {
		Address::P2wpkh(hash) => Ok(hash),
		_ => Err("address".into()),
	}
}

#[test]
fn bip143_example() -> Result {
	let (_, example) = BIP143.split_once("=== Native P2WPKH ===").ok_or("example")?;
	let (example, _) = example.split_once("=== P2SH-P2WPKH ===").ok_or("end")?;
	let field = |name: &str| -> Result<&str> {
		let (_, rest) = example.split_once(name).ok_or("field")?;
		Ok(rest.split_whitespace().next().ok_or("value")?)
	};

	let raw = unhex_vec(field("The following is an unsigned transaction:")?)?;
	let mut reader = Reader(&raw);
	let version = reader.u32()?;
	let inputs = inputs(&mut reader, &[625_000_000, 600_000_000])?;
	let outputs = outputs(&mut reader)?;
	let tx = Transaction::new(version, reader.u32()?, &inputs, &outputs)?;
	assert!(reader.0.is_empty());
	assert_eq!(tx.txid()?, sha256d(&raw));

	let public_key = unhex::<33>(field("public key   :")?)?;
	let hash = Bip143::new(&tx)?.p2wpkh(1, &key_hash(&public_key)?)?;
	assert_eq!(hex(&hash), field("sigHash:")?);
	verify(hash, &signature(&unhex_vec(field("signature:")?)?)?, &public_key)
}

#[test]
fn mainnet_p2wpkh() -> Result {
	let (mut kinds, mut lengths, mut counts) = (Vec::new(), Vec::new(), Vec::new());
	for line in MAINNET_P2WPKH.lines() {
		let [_, txid, amounts, raw] =
			line.split(' ').collect::<Vec<_>>().try_into().map_err(|_| "line")?;
		let amounts = amounts.split(',').map(|n| Ok(n.parse()?)).collect::<Result<Vec<u64>>>()?;
		let raw = unhex_vec(raw)?;
		let mut reader = Reader(&raw);
		let version = reader.u32()?;
		assert_eq!(reader.array()?, [0, 1]);
		let inputs = inputs(&mut reader, &amounts)?;
		let outputs = outputs(&mut reader)?;
		let mut keys = Vec::new();
		for _ in &inputs {
			assert_eq!(reader.size()?, 2);
			let der = reader.item()?;
			keys.push((signature(der)?, <[u8; 33]>::try_from(reader.item()?)?));
			lengths.push(der.len());
		}
		let tx = Transaction::new(version, reader.u32()?, &inputs, &outputs)?;
		assert!(reader.0.is_empty());

		let mut displayed = tx.txid()?;
		displayed.reverse();
		assert_eq!(hex(&displayed), txid);

		let hashes = Bip143::new(&tx)?;
		for (position, (signature, public_key)) in keys.iter().enumerate() {
			verify(hashes.p2wpkh(position, &key_hash(public_key)?)?, signature, public_key)?;
		}

		let witnesses: Vec<_> = keys
			.into_iter()
			.map(|(signature, public_key)| Witness::P2wpkh { signature, public_key })
			.collect();
		let mut buf = vec![0; tx.signed_len(&witnesses)?];
		assert_eq!(tx.encode_signed(&witnesses, &mut buf)?, raw.len());
		assert_eq!(buf, raw);
		buf.pop();
		assert_eq!(tx.encode_signed(&witnesses, &mut buf), Err(Error::BufferTooSmall));
		let fewer = witnesses.get(1..).ok_or("witnesses")?;
		assert_eq!(tx.signed_len(fewer), Err(Error::InvalidLength));
		assert_eq!(hashes.p2wpkh(inputs.len(), &[0; 20]), Err(Error::InvalidLength));

		kinds.extend(outputs.iter().map(|output| core::mem::discriminant(&output.address)));
		counts.push(inputs.len());
	}
	// What the sample covers: every output type, every DER length, and a three-byte count.
	for text in ADDRESSES {
		assert!(kinds.contains(&core::mem::discriminant(&Address::parse(text)?)), "{text}");
	}
	assert!([70, 71, 72].iter().all(|len| lengths.contains(len)));
	assert_eq!(counts, [1, 2, 3, 260]);
	Ok(())
}

/// Verifies a BIP-340 signature with libsecp256k1.
fn verify_schnorr(hash: [u8; 32], signature: [u8; 64], key: [u8; 32]) -> Result {
	let key = secp256k1::XOnlyPublicKey::from_byte_array(key).map_err(text)?;
	secp256k1::schnorr::Signature::from_byte_array(signature).verify(&hash, &key).map_err(text)?;
	Ok(())
}

#[test]
fn mainnet_p2tr() -> Result {
	let (mut kinds, mut counts) = (Vec::new(), Vec::new());
	for line in MAINNET_P2TR.lines() {
		let [_, txid, amounts, keys, raw] =
			line.split(' ').collect::<Vec<_>>().try_into().map_err(|_| "line")?;
		let amounts = amounts.split(',').map(|n| Ok(n.parse()?)).collect::<Result<Vec<u64>>>()?;
		let keys = keys.split(',').map(unhex::<32>).collect::<Result<Vec<_>>>()?;
		let raw = unhex_vec(raw)?;
		let mut reader = Reader(&raw);
		let version = reader.u32()?;
		assert_eq!(reader.array()?, [0, 1]);
		let mut inputs = inputs(&mut reader, &amounts)?;
		for (input, index) in inputs.iter_mut().zip(0..) {
			input.index = index;
		}
		let outputs = outputs(&mut reader)?;
		let mut signatures = Vec::new();
		for _ in &inputs {
			assert_eq!(reader.size()?, 1);
			signatures.push(<[u8; 64]>::try_from(reader.item()?)?);
		}
		let tx = Transaction::new(version, reader.u32()?, &inputs, &outputs)?;
		assert!(reader.0.is_empty());

		let mut displayed = tx.txid()?;
		displayed.reverse();
		assert_eq!(hex(&displayed), txid);

		let hashes = Bip341::new(&tx, |input| {
			let index = usize::try_from(input.index).map_err(|_| Error::Unsupported)?;
			keys.get(index).copied().map(Address::P2tr).ok_or(Error::Unsupported)
		})?;
		for (position, (signature, key)) in signatures.iter().zip(&keys).enumerate() {
			verify_schnorr(hashes.key_path(position)?, *signature, *key)?;
		}
		assert_eq!(hashes.key_path(inputs.len()), Err(Error::InvalidLength));

		let witnesses: Vec<_> =
			signatures.into_iter().map(|signature| Witness::P2tr { signature }).collect();
		let mut buf = vec![0; tx.signed_len(&witnesses)?];
		tx.encode_signed(&witnesses, &mut buf)?;
		assert_eq!(buf, raw);

		kinds.extend(outputs.iter().map(|output| core::mem::discriminant(&output.address)));
		counts.push(inputs.len());
	}
	for text in ADDRESSES {
		assert!(kinds.contains(&core::mem::discriminant(&Address::parse(text)?)), "{text}");
	}
	assert_eq!(counts, [1, 1, 2, 55]);
	Ok(())
}

fn input(amount: u64) -> Input {
	Input { txid: [7; 32], vout: 0, amount, sequence: u32::MAX, change: false, index: 0 }
}

fn output(amount: u64) -> Output {
	Output { address: Address::P2wpkh([1; 20]), amount, change: None }
}

const ANY: Policy<'_> = Policy {
	recipients: None,
	max_amount: MAX_MONEY,
	max_fee: MAX_MONEY,
	max_inputs: usize::MAX,
	max_outputs: usize::MAX,
	max_change_index: u32::MAX,
};

/// Stands in for the change branch of an account.
fn change_address(index: u32) -> core::result::Result<Address, Error> {
	match u8::try_from(index) {
		Ok(index) => Ok(Address::P2wpkh([index; 20])),
		Err(_) => Err(Error::Unsupported),
	}
}

#[test]
fn policy_rules() -> Result {
	let check = |policy: Policy<'_>, inputs: &[Input], outputs: &[Output]| -> Result<_> {
		Ok(policy.check(&Transaction::new(2, 0, inputs, outputs)?, change_address).err())
	};
	let refused = |violation| Some(SignError::Policy(violation));
	let coins = [input(600), Input { vout: 1, ..input(400) }];
	let (alice, bob) = (Address::P2tr([0xa; 32]), Address::P2sh([0xb; 20]));
	let pay = |address, amount| Output { address, amount, change: None };
	let change =
		|index, amount| Output { address: Address::P2wpkh([7; 20]), amount, change: Some(index) };
	// Sends 500 out, returns 450, and pays 50 as fee.
	let outputs = [pay(alice, 300), change(7, 450), pay(bob, 200)];
	let exact = Policy {
		recipients: Some(&[bob, alice]),
		max_amount: 500,
		max_fee: 50,
		max_inputs: 2,
		max_outputs: 3,
		max_change_index: 7,
	};
	assert_eq!(check(exact, &coins, &outputs)?, None);
	assert_eq!(check(ANY, &coins, &outputs)?, None);

	for (policy, violation) in [
		(Policy { max_inputs: 1, ..exact }, Violation::Inputs),
		(Policy { max_outputs: 2, ..exact }, Violation::Outputs),
		(Policy { max_change_index: 6, ..exact }, Violation::ChangeIndex),
		(Policy { max_fee: 49, ..exact }, Violation::Fee),
		(Policy { max_amount: 499, ..exact }, Violation::Amount),
		(Policy { recipients: Some(&[alice]), ..exact }, Violation::Recipient),
		(Policy { recipients: Some(&[]), ..exact }, Violation::Recipient),
	] {
		assert_eq!(check(policy, &coins, &outputs)?, refused(violation));
	}

	// The same coin twice, next to each other and apart; the same index of another transaction
	// is another coin.
	let [first, second] = coins;
	for coins in [vec![first, first], vec![first, second, Input { amount: 1, ..first }]] {
		assert_eq!(check(ANY, &coins, &[pay(bob, 1)])?, refused(Violation::DuplicateInput));
	}
	assert_eq!(check(ANY, &[first, Input { txid: [8; 32], ..first }], &[pay(bob, 1)])?, None);

	// Change declared at an index where the account has another address, also if the address
	// is an allowed recipient or a script of another type with the same hash.
	assert_eq!(check(ANY, &coins, &[change(6, 1)])?, refused(Violation::Change));
	for address in [alice, Address::P2pkh([7; 20])] {
		let outputs = [Output { address, ..change(7, 950) }];
		assert_eq!(check(exact, &coins, &outputs)?, refused(Violation::Change));
	}
	assert_eq!(check(ANY, &coins, &[change(256, 1)])?, Some(SignError::Failed(Error::Unsupported)));

	// An own address that is not declared as change is a payment.
	let undeclared = [Output { change: None, ..change(7, 950) }];
	assert_eq!(check(exact, &coins, &undeclared)?, refused(Violation::Recipient));
	let anyone = Policy { recipients: None, ..exact };
	assert_eq!(check(anyone, &coins, &undeclared)?, refused(Violation::Amount));
	Ok(())
}

#[test]
fn bip143_commits_to_every_field_but_other_amounts() -> Result {
	let hash = |version, lock_time, inputs: &[Input], outputs: &[Output], key: u8| -> Result<_> {
		let tx = Transaction::new(version, lock_time, inputs, outputs)?;
		Ok(Bip143::new(&tx)?.p2wpkh(0, &[key; 20])?)
	};
	let (a, b, out) = (input(10), input(20), output(5));
	let base = hash(2, 0, &[a, b], &[out, out], 0)?;
	for changed in [
		hash(1, 0, &[a, b], &[out, out], 0)?,
		hash(2, 1, &[a, b], &[out, out], 0)?,
		hash(2, 0, &[a, b], &[out, out], 1)?,
		hash(2, 0, &[a], &[out, out], 0)?,
		hash(2, 0, &[a, b], &[out], 0)?,
		hash(2, 0, &[input(11), b], &[out, out], 0)?,
		hash(2, 0, &[a, Input { txid: [8; 32], ..b }], &[out, out], 0)?,
		hash(2, 0, &[a, Input { vout: 1, ..b }], &[out, out], 0)?,
		hash(2, 0, &[a, Input { sequence: 0, ..b }], &[out, out], 0)?,
		hash(2, 0, &[a, b], &[out, output(6)], 0)?,
		hash(2, 0, &[a, b], &[out, Output { address: Address::P2sh([1; 20]), ..out }], 0)?,
	] {
		assert_ne!(changed, base);
	}
	// This is why the fee limit of `btc-bip84-v1` depends on true input amounts.
	assert_eq!(hash(2, 0, &[a, input(21)], &[out, out], 0)?, base);
	Ok(())
}

#[test]
fn bip341_commits_to_every_field() -> Result {
	let hash = |version, lock_time, inputs: &[Input], outputs: &[Output]| -> Result<_> {
		let tx = Transaction::new(version, lock_time, inputs, outputs)?;
		let hashes = Bip341::new(&tx, |input| change_address(input.index))?;
		Ok((hashes.key_path(0)?, hashes.key_path(1)?))
	};
	let (a, b, out) = (input(10), Input { vout: 1, ..input(20) }, output(5));
	let base = hash(2, 0, &[a, b], &[out, out])?;
	assert_ne!(base.0, base.1);
	for changed in [
		hash(1, 0, &[a, b], &[out, out])?,
		hash(2, 1, &[a, b], &[out, out])?,
		hash(2, 0, &[a, b, b], &[out, out])?,
		hash(2, 0, &[a, b], &[out])?,
		hash(2, 0, &[a, Input { amount: 21, ..b }], &[out, out])?,
		hash(2, 0, &[a, Input { txid: [8; 32], ..b }], &[out, out])?,
		hash(2, 0, &[a, Input { vout: 2, ..b }], &[out, out])?,
		hash(2, 0, &[a, Input { sequence: 0, ..b }], &[out, out])?,
		hash(2, 0, &[a, Input { index: 1, ..b }], &[out, out])?,
		hash(2, 0, &[a, b], &[out, output(6)])?,
		hash(2, 0, &[a, b], &[out, Output { address: Address::P2sh([1; 20]), ..out }])?,
	] {
		assert_ne!(changed.0, base.0);
		assert_ne!(changed.1, base.1);
	}
	let (inputs, outputs) = ([Input { index: 256, ..a }], [out]);
	let tx = Transaction::new(2, 0, &inputs, &outputs)?;
	let failed = Bip341::new(&tx, |input| change_address(input.index));
	assert_eq!(failed.err(), Some(Error::Unsupported));
	Ok(())
}

#[test]
fn amounts_are_checked() -> Result {
	let new = |inputs: &[u64], outputs: &[u64]| {
		let inputs: Vec<_> = inputs.iter().copied().map(input).collect();
		let outputs: Vec<_> = outputs.iter().copied().map(output).collect();
		Transaction::new(2, 0, &inputs, &outputs).map(|tx| tx.fee())
	};
	assert_eq!(new(&[10, 20], &[5, 22]), Ok(3));
	assert_eq!(new(&[MAX_MONEY], &[MAX_MONEY]), Ok(0));
	assert_eq!(new(&[], &[1]), Err(Error::InvalidLength));
	assert_eq!(new(&[1], &[]), Err(Error::InvalidLength));
	let over = MAX_MONEY.saturating_add(1);
	for (inputs, outputs) in [
		(&[over][..], &[1][..]),
		(&[MAX_MONEY, 1], &[1]),
		(&[u64::MAX, 2], &[1]),
		(&[MAX_MONEY], &[over]),
		(&[MAX_MONEY], &[u64::MAX, 2]),
		(&[10, 20], &[31]),
	] {
		assert_eq!(new(inputs, outputs), Err(Error::LimitExceeded), "{inputs:?} {outputs:?}");
	}
	Ok(())
}

#[test]
fn ecdsa_signature_range() -> Result {
	let half = unhex("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0")?;
	let above_half = unhex("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1")?;
	let order = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")?;
	let below_order = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140")?;
	assert!(EcdsaSignature::new(below_order, half).is_ok());
	for (r, s) in [([0; 32], half), (order, half), (half, [0; 32]), (half, above_half)] {
		assert_eq!(EcdsaSignature::new(r, s), Err(Error::InvalidSignature));
	}
	Ok(())
}

#[test]
fn der_matches_libsecp256k1() -> Result {
	let (inputs, outputs) = ([input(1)], [output(1)]);
	let tx = Transaction::new(2, 0, &inputs, &outputs)?;
	// Every number of leading zero bytes, with the next bit set and clear.
	for zeros in 0..32_usize {
		for (first, rest) in [(0x7f, 0xff), (0x80, 0), (1, 0)] {
			let mut r = [0; 32];
			for (position, byte) in r.iter_mut().skip(zeros).enumerate() {
				*byte = if position == 0 { first } else { rest };
			}
			let mut s = r;
			*s.first_mut().ok_or("s")? &= 0x3f;
			*s.last_mut().ok_or("s")? |= 1;
			let signature = EcdsaSignature::new(r, s)?;
			let der = secp256k1::ecdsa::Signature::from_compact(&[r, s].concat())
				.map_err(text)?
				.serialize_der();
			let witness = Witness::P2wpkh { signature, public_key: [2; 33] };
			let mut buf = vec![0; tx.signed_len(&[witness])?];
			tx.encode_signed(&[witness], &mut buf)?;
			let mut expected = vec![2, u8::try_from(der.len())?.saturating_add(1)];
			expected.extend_from_slice(&der);
			expected.extend_from_slice(&[1, 33]);
			expected.extend_from_slice(&[2; 33]);
			expected.extend_from_slice(&[0; 4]);
			assert!(buf.ends_with(&expected), "{}", hex(&r));
		}
	}
	Ok(())
}

#[test]
fn counts_use_compact_sizes() -> Result {
	let inputs = [input(1)];
	for (count, size) in [(252, 1), (253, 3), (65_535, 3), (65_536, 5)] {
		let outputs = vec![output(0); count];
		let tx = Transaction::new(2, 0, &inputs, &outputs)?;
		let signature = EcdsaSignature::new([1; 32], [1; 32])?;
		let witness = Witness::P2wpkh { signature, public_key: [2; 33] };
		let mut raw = vec![0; tx.signed_len(&[witness])?];
		tx.encode_signed(&[witness], &mut raw)?;
		// After version, marker, flag, and one input.
		let prefix = raw.get(48..).and_then(|rest| rest.get(..size)).ok_or("prefix")?;
		let expected = match size {
			1 => vec![u8::try_from(count)?],
			3 => [&[0xfd][..], &u16::try_from(count)?.to_le_bytes()].concat(),
			_ => [&[0xfe][..], &u32::try_from(count)?.to_le_bytes()].concat(),
		};
		assert_eq!(prefix, expected);
		// 48 bytes before the count, 31 per output, 107 of witness, and 4 of lock time.
		let len = count.checked_mul(31).and_then(|n| n.checked_add(size)?.checked_add(159));
		assert_eq!(Some(raw.len()), len);
	}
	Ok(())
}

#[test]
fn empty_witness_is_not_encoded() -> Result {
	let (inputs, outputs) = ([input(1)], [output(1)]);
	let tx = Transaction::new(2, 0, &inputs, &outputs)?;
	assert_eq!(tx.signed_len(&[Witness::Empty]), Err(Error::InvalidLength));
	assert_eq!(tx.encode_signed(&[Witness::Empty], &mut [0; 200]), Err(Error::InvalidLength));
	Ok(())
}

#[cfg(feature = "p2wpkh")]
mod bip84 {
	use sigroot_btc::hd::{self, Bip84Account, Mnemonic, WordCount};
	use sigroot_btc::{Entropy, Signer};
	use sigroot_hd::{ExtendedPrivateKey, HARDENED};

	use super::*;

	const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
		abandon abandon abandon about";

	fn account() -> Result<Bip84Account> {
		Ok(Bip84Account::from_mnemonic(&Mnemonic::parse(PHRASE)?, "", 0)?)
	}

	#[test]
	fn vectors() -> Result {
		assert_eq!(Bip84Account::PROFILE, "btc-bip84-v1");
		assert!(BIP84.contains(&format!("mnemonic = {PHRASE}\n")));
		let account = account()?;
		for (path, change, index) in [
			("m/84'/0'/0'/0/0", false, 0),
			("m/84'/0'/0'/0/1", false, 1),
			("m/84'/0'/0'/1/0", true, 0),
		] {
			let (_, vector) = BIP84.split_once(&format!("address = {path}\n")).ok_or("path")?;
			let field = |name: &str| -> Result<&str> {
				let (_, rest) = vector.split_once(name).ok_or("field")?;
				Ok(rest.lines().next().ok_or("value")?)
			};
			assert_eq!(hex(&account.public_key(change, index)?), field("pubkey  = ")?);
			assert_eq!(account.address(change, index)?.to_string(), field("address = ")?);
		}
		Ok(())
	}

	#[test]
	fn derivation_limits() -> Result {
		let mnemonic = Mnemonic::parse(PHRASE)?;
		let seed = mnemonic.to_seed("")?;
		let unsupported = Some(Error::Unsupported);
		assert_eq!(Bip84Account::from_seed(&seed, HARDENED).err(), unsupported);
		assert!(Bip84Account::from_seed(&seed, HARDENED - 1).is_ok());
		let account = account()?;
		for change in [false, true] {
			assert_eq!(account.public_key(change, HARDENED).err(), unsupported);
			assert_eq!(account.address(change, u32::MAX).err(), unsupported);
			assert!(account.address(change, HARDENED - 1).is_ok());
		}
		for (len, accepted) in [(16, true), (20, false), (24, false), (28, false), (32, true)] {
			let mnemonic = Mnemonic::from_entropy(&vec![0; len])?;
			let result = Bip84Account::from_mnemonic(&mnemonic, "", 0);
			assert_eq!(result.err(), (!accepted).then_some(Error::Unsupported), "{len}");
		}
		assert_ne!(
			Bip84Account::from_mnemonic(&mnemonic, "TREZOR", 0)?.address(false, 0)?,
			account.address(false, 0)?
		);
		assert_eq!(format!("{account:?}"), "Bip84Account([REDACTED])");
		Ok(())
	}

	struct Source(core::result::Result<u8, Error>);

	impl Entropy for Source {
		fn fill(&mut self, dest: &mut [u8]) -> core::result::Result<(), Error> {
			dest.fill(self.0?);
			Ok(())
		}
	}

	#[test]
	fn generates_24_words() -> Result {
		assert_eq!(hd::generate_mnemonic(&mut Source(Ok(0)))?.word_count(), WordCount::W24);
		let failing = hd::generate_mnemonic(&mut Source(Err(Error::Entropy)));
		assert_eq!(failing.err(), Some(Error::Entropy));
		Ok(())
	}

	/// Same signatures as libsecp256k1 over the same hash, with keys derived here separately.
	#[test]
	fn signatures_match_libsecp256k1() -> Result {
		const ACCOUNT: u32 = 3;
		let seed = Mnemonic::parse(PHRASE)?.to_seed("")?;
		let account = Bip84Account::from_seed(&seed, ACCOUNT)?;
		let inputs: Vec<_> = (0..40)
			.map(|index| Input { vout: index, index, change: index % 3 == 0, ..input(1_000) })
			.collect();
		let outputs = [
			output(30_000),
			Output { address: account.address(true, 9)?, amount: 5, change: Some(9) },
		];
		let tx = Transaction::new(2, 978_000, &inputs, &outputs)?;
		let mut witnesses = vec![Witness::Empty; inputs.len()];
		account.sign(&tx, &ANY, &mut witnesses)?;

		let hashes = Bip143::new(&tx)?;
		let root = ExtendedPrivateKey::from_seed(seed.expose())?;
		for (position, (input, witness)) in inputs.iter().zip(&witnesses).enumerate() {
			let Witness::P2wpkh { signature, public_key } = witness else {
				return Err("witness".into());
			};
			let change = if input.change { 1 } else { 0 };
			let path = [84 | HARDENED, HARDENED, ACCOUNT | HARDENED, change, input.index];
			let secret = *root.derive_path(&path)?.private_key().expose();
			let secret = secp256k1::SecretKey::from_secret_bytes(secret).map_err(text)?;
			assert_eq!(secp256k1::PublicKey::from_secret_key(&secret).serialize(), *public_key);

			let hash = hashes.p2wpkh(position, &key_hash(public_key)?)?;
			let message = secp256k1::Message::from_digest(hash);
			let expected = secp256k1::ecdsa::sign(message, &secret).serialize_compact();
			assert_eq!([*signature.r(), *signature.s()].concat(), expected);
			verify(hash, signature, public_key)?;
		}
		let mut buf = vec![0; tx.signed_len(&witnesses)?];
		assert_eq!(tx.encode_signed(&witnesses, &mut buf)?, buf.len());
		Ok(())
	}

	#[test]
	fn failure_leaves_no_witness() -> Result {
		let account = account()?;
		let outputs = [output(1)];
		let good = [input(1), Input { vout: 1, ..input(1) }];
		let tx = Transaction::new(2, 0, &good, &outputs)?;
		let mut signed = [Witness::Empty; 2];
		account.sign(&tx, &ANY, &mut signed)?;
		assert!(!signed.contains(&Witness::Empty));

		let bad = [input(1), Input { vout: 1, index: HARDENED, ..input(1) }];
		let mut witnesses = signed;
		let tx_bad = Transaction::new(2, 0, &bad, &outputs)?;
		assert_eq!(account.sign(&tx_bad, &ANY, &mut witnesses), Err(Error::Unsupported.into()));
		assert_eq!(witnesses, [Witness::Empty; 2]);

		let mut witnesses = signed;
		let no_fee = Policy { max_fee: 0, ..ANY };
		assert_eq!(account.sign(&tx, &no_fee, &mut witnesses), Err(Violation::Fee.into()));
		assert_eq!(witnesses, [Witness::Empty; 2]);

		let [first, second] = signed;
		for mut witnesses in [vec![], vec![first], vec![first, second, first]] {
			assert_eq!(account.sign(&tx, &ANY, &mut witnesses), Err(Error::InvalidLength.into()));
			assert!(witnesses.iter().all(|witness| *witness == Witness::Empty));
		}
		Ok(())
	}

	/// The signer derives change itself: only the address at the declared index of its own
	/// change branch passes.
	#[test]
	fn change_is_derived() -> Result {
		let account = account()?;
		let other = Bip84Account::from_mnemonic(&Mnemonic::parse(PHRASE)?, "", 1)?;
		let policy = Policy { max_amount: 0, ..ANY };
		let sign = |address, change| -> Result<_> {
			let (inputs, outputs) = ([input(10)], [Output { address, amount: 9, change }]);
			let tx = Transaction::new(2, 0, &inputs, &outputs)?;
			Ok(account.sign(&tx, &policy, &mut [Witness::Empty]).err())
		};
		assert_eq!(sign(account.address(true, 5)?, Some(5))?, None);
		for address in
			[account.address(true, 6)?, account.address(false, 5)?, other.address(true, 5)?]
		{
			assert_eq!(sign(address, Some(5))?, Some(Violation::Change.into()));
		}
		assert_eq!(sign(account.address(true, 5)?, None)?, Some(Violation::Amount.into()));
		let hardened = sign(account.address(true, 5)?, Some(5 | HARDENED))?;
		assert_eq!(hardened, Some(Error::Unsupported.into()));
		Ok(())
	}

	/// Documented weakness of `btc-bip84-v1`: a host that lies about input amounts and obtains two
	/// signatures gets a valid transaction with a fee above the limit.
	#[test]
	fn two_signatures_defeat_the_fee_limit() -> Result {
		let account = account()?;
		let policy = Policy { max_fee: 1_000, ..ANY };
		let a = Input { index: 1, ..input(100_000) };
		let b = Input { vout: 1, index: 2, ..input(100_000) };
		let outputs = [output(100_000)];
		let sign = |inputs: &[Input; 2]| -> Result<_> {
			let mut witnesses = [Witness::Empty; 2];
			let tx = Transaction::new(2, 0, inputs, &outputs)?;
			Ok(account.sign(&tx, &policy, &mut witnesses).map(|()| witnesses))
		};
		let truth = [a, b];
		assert_eq!(sign(&truth)?, Err(Violation::Fee.into()));

		let [from_first, _] = sign(&[a, Input { amount: 1_000, ..b }])??;
		let [_, from_second] = sign(&[Input { amount: 1_000, ..a }, b])??;
		let tx = Transaction::new(2, 0, &truth, &outputs)?;
		assert_eq!(tx.fee(), 100_000);
		let hashes = Bip143::new(&tx)?;
		for (position, witness) in [from_first, from_second].iter().enumerate() {
			let Witness::P2wpkh { signature, public_key } = witness else {
				return Err("witness".into());
			};
			verify(hashes.p2wpkh(position, &key_hash(public_key)?)?, signature, public_key)?;
		}
		Ok(())
	}

	type Core<D> = <D as sha2::digest::block_api::CoreProxy>::Core;

	#[test]
	fn secrets_zeroize_on_drop() {
		fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
		zeroize_on_drop::<k256::ecdsa::SigningKey>();
		// The RFC 6979 state: `Hmac` has no marker of its own; it is two of these cores and this
		// buffer.
		zeroize_on_drop::<Core<Sha256>>();
		zeroize_on_drop::<sha2::digest::block_api::Buffer<Core<Sha256>>>();
	}
}

#[cfg(feature = "taproot")]
mod bip86 {
	use k256::schnorr::{self, SigningKey, VerifyingKey};
	use sigroot_btc::Signer;
	use sigroot_btc::hd::{Bip86Account, Mnemonic};
	use sigroot_hd::{ExtendedPrivateKey, HARDENED};

	use super::*;

	const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
		abandon abandon abandon about";

	fn account() -> Result<Bip86Account> {
		Ok(Bip86Account::from_mnemonic(&Mnemonic::parse(PHRASE)?, "", 0)?)
	}

	#[test]
	fn vectors() -> Result {
		assert_eq!(Bip86Account::PROFILE, "btc-bip86-v1");
		assert!(BIP86.contains(&format!("mnemonic = {PHRASE}\n")));
		let account = account()?;
		for (path, change, index) in [
			("m/86'/0'/0'/0/0", false, 0),
			("m/86'/0'/0'/0/1", false, 1),
			("m/86'/0'/0'/1/0", true, 0),
		] {
			let (_, vector) = BIP86.split_once(&format!("address = {path}\n")).ok_or("path")?;
			let field = |name: &str| -> Result<&str> {
				let (_, rest) = vector.split_once(name).ok_or("field")?;
				Ok(rest.lines().next().ok_or("value")?)
			};
			let address = account.address(change, index)?;
			assert_eq!(script(&address)?, field("scriptPubKey = ")?);
			assert_eq!(address.to_string(), field("address      = ")?);
		}
		Ok(())
	}

	/// The vectors of BIP-340 on the implementation used for signing.
	#[test]
	fn bip340_vectors() -> Result {
		let (mut signed, mut valid, mut invalid) = (0, 0, 0);
		for line in BIP340.lines().skip(1) {
			let fields: Vec<_> = line.split(',').collect();
			let [_, secret, public, aux, message, signature, result, ..] = fields.as_slice() else {
				return Err("line".into());
			};
			let (message, signature) = (unhex_vec(message)?, unhex_vec(signature)?);
			if !secret.is_empty() {
				let key = SigningKey::from_slice(&unhex_vec(secret)?)?;
				assert_eq!(key.verifying_key().to_bytes().as_slice(), unhex_vec(public)?);
				let ours = key.sign_raw(&message, &unhex(aux)?)?;
				assert_eq!(ours.to_bytes().as_slice(), signature);
				signed += 1;
			}
			let verified = VerifyingKey::from_slice(&unhex_vec(public)?).and_then(|key| {
				key.verify_raw(&message, &schnorr::Signature::from_slice(&signature)?)
			});
			assert_eq!(verified.is_ok(), *result == "TRUE", "{line}");
			if verified.is_ok() { valid += 1 } else { invalid += 1 }
		}
		assert_eq!((signed, valid, invalid), (8, 9, 10));
		Ok(())
	}

	#[test]
	fn derivation_limits() -> Result {
		let seed = Mnemonic::parse(PHRASE)?.to_seed("")?;
		let unsupported = Some(Error::Unsupported);
		assert_eq!(Bip86Account::from_seed(&seed, HARDENED).err(), unsupported);
		assert_eq!(account()?.address(false, HARDENED).err(), unsupported);
		let medium = Mnemonic::from_entropy(&[0; 24])?;
		assert_eq!(Bip86Account::from_mnemonic(&medium, "", 0).err(), unsupported);
		assert_eq!(format!("{:?}", account()?), "Bip86Account([REDACTED])");
		Ok(())
	}

	/// Output key of `secret` without a script tree, computed by libsecp256k1.
	fn output_key(secret: [u8; 32]) -> Result<secp256k1::Keypair> {
		let internal = secp256k1::Keypair::from_secret_bytes(secret).map_err(text)?;
		let tag = Sha256::digest("TapTweak");
		let public = internal.x_only_public_key().0.to_byte_array();
		let tweak = Sha256::digest([&tag[..], &tag[..], &public[..]].concat()).into();
		let tweak = secp256k1::Scalar::from_be_bytes(tweak).map_err(|_| "tweak")?;
		Ok(internal.add_xonly_tweak(&tweak).map_err(text)?)
	}

	/// Same keys and signatures as libsecp256k1, with keys derived here separately.
	#[test]
	fn signatures_match_libsecp256k1() -> Result {
		const ACCOUNT: u32 = 3;
		let seed = Mnemonic::parse(PHRASE)?.to_seed("")?;
		let account = Bip86Account::from_seed(&seed, ACCOUNT)?;
		let inputs: Vec<_> = (0..40)
			.map(|index| Input { vout: index, index, change: index % 3 == 0, ..input(1_000) })
			.collect();
		let outputs = [
			output(30_000),
			Output { address: account.address(true, 9)?, amount: 5, change: Some(9) },
		];
		let tx = Transaction::new(2, 978_000, &inputs, &outputs)?;
		let mut witnesses = vec![Witness::Empty; inputs.len()];
		account.sign(&tx, &ANY, &mut witnesses)?;

		let hashes = Bip341::new(&tx, |input| account.address(input.change, input.index))?;
		let root = ExtendedPrivateKey::from_seed(seed.expose())?;
		for (position, (input, witness)) in inputs.iter().zip(&witnesses).enumerate() {
			let Witness::P2tr { signature } = witness else { return Err("witness".into()) };
			let change = if input.change { 1 } else { 0 };
			let path = [86 | HARDENED, HARDENED, ACCOUNT | HARDENED, change, input.index];
			let key = output_key(*root.derive_path(&path)?.private_key().expose())?;
			let public = key.x_only_public_key().0.to_byte_array();
			assert_eq!(account.address(input.change, input.index)?, Address::P2tr(public));

			let hash = hashes.key_path(position)?;
			let expected =
				secp256k1::schnorr::sign_with_aux_rand(&hash, &key, &[0; 32]).to_byte_array();
			assert_eq!(*signature, expected);
			verify_schnorr(hash, *signature, public)?;
		}
		Ok(())
	}

	#[test]
	fn failure_leaves_no_witness() -> Result {
		let account = account()?;
		let outputs = [output(1)];
		let good = [input(1), Input { vout: 1, ..input(1) }];
		let tx = Transaction::new(2, 0, &good, &outputs)?;
		let mut signed = [Witness::Empty; 2];
		account.sign(&tx, &ANY, &mut signed)?;
		assert!(!signed.contains(&Witness::Empty));

		let bad = [input(1), Input { vout: 1, index: HARDENED, ..input(1) }];
		let tx_bad = Transaction::new(2, 0, &bad, &outputs)?;
		let mut witnesses = signed;
		assert_eq!(account.sign(&tx_bad, &ANY, &mut witnesses), Err(Error::Unsupported.into()));
		assert_eq!(witnesses, [Witness::Empty; 2]);

		let mut witnesses = signed;
		let no_fee = Policy { max_fee: 0, ..ANY };
		assert_eq!(account.sign(&tx, &no_fee, &mut witnesses), Err(Violation::Fee.into()));
		assert_eq!(witnesses, [Witness::Empty; 2]);

		let mut short = signed.get(1..).ok_or("short")?.to_vec();
		assert_eq!(account.sign(&tx, &ANY, &mut short), Err(Error::InvalidLength.into()));
		assert_eq!(short, [Witness::Empty]);
		Ok(())
	}

	#[test]
	fn change_is_derived() -> Result {
		let account = account()?;
		let policy = Policy { max_amount: 0, ..ANY };
		let sign = |address| -> Result<_> {
			let (inputs, outputs) = ([input(10)], [Output { address, amount: 9, change: Some(5) }]);
			let tx = Transaction::new(2, 0, &inputs, &outputs)?;
			Ok(account.sign(&tx, &policy, &mut [Witness::Empty]).err())
		};
		assert_eq!(sign(account.address(true, 5)?)?, None);
		for address in [account.address(true, 6)?, account.address(false, 5)?] {
			assert_eq!(sign(address)?, Some(Violation::Change.into()));
		}
		Ok(())
	}

	/// The attack that works on `btc-bip84-v1` does not work here: a signature made with a false
	/// amount of any input is invalid for the real coins.
	#[test]
	fn two_signatures_do_not_defeat_the_fee_limit() -> Result {
		let account = account()?;
		let policy = Policy { max_fee: 1_000, ..ANY };
		let a = Input { index: 1, ..input(100_000) };
		let b = Input { vout: 1, index: 2, ..input(100_000) };
		let outputs = [output(100_000)];
		let sign = |inputs: &[Input; 2]| -> Result<_> {
			let mut witnesses = [Witness::Empty; 2];
			let tx = Transaction::new(2, 0, inputs, &outputs)?;
			Ok(account.sign(&tx, &policy, &mut witnesses).map(|()| witnesses))
		};
		let truth = [a, b];
		assert_eq!(sign(&truth)?, Err(Violation::Fee.into()));

		let first = sign(&[a, Input { amount: 1_000, ..b }])??;
		let second = sign(&[Input { amount: 1_000, ..a }, b])??;
		let tx = Transaction::new(2, 0, &truth, &outputs)?;
		let hashes = Bip341::new(&tx, |input| account.address(input.change, input.index))?;
		for witnesses in [first, second] {
			for (position, (witness, input)) in witnesses.iter().zip(&truth).enumerate() {
				let Witness::P2tr { signature } = witness else { return Err("witness".into()) };
				let Address::P2tr(key) = account.address(input.change, input.index)? else {
					return Err("address".into());
				};
				assert!(verify_schnorr(hashes.key_path(position)?, *signature, key).is_err());
			}
		}
		Ok(())
	}

	#[test]
	fn secrets_zeroize_on_drop() {
		fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
		zeroize_on_drop::<SigningKey>();
	}
}
