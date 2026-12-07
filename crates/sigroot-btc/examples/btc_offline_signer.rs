//! Demonstrates the offline signing API with public test data.
//!
//! Flow: derive a `btc-bip86-v1` account → build a payment with change → sign under an explicit
//! policy → encode.
//!
//! Uses the mnemonic of the BIP-86 test vectors with an empty passphrase. The coins do not exist.
//! These values are public fixtures for demonstration only; this example is not a wallet and must
//! not be used with real funds or real secrets.

#![allow(missing_docs)]

use sigroot_btc::hd::{Bip86Account, Mnemonic};
use sigroot_btc::{Address, Input, Output, Policy, Signer, Transaction, Witness};

const TEST_MNEMONIC: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// First receiving address, `m/86'/0'/0'/0/0`, published in BIP-86 for [`TEST_MNEMONIC`].
const EXPECTED_ADDRESS: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

/// P2WPKH address from the examples in BIP-173.
const RECIPIENT: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

fn main() -> Result<(), Box<dyn core::error::Error>> {
	let account = Bip86Account::from_mnemonic(&Mnemonic::parse(TEST_MNEMONIC)?, "", 0)?;
	let address = account.address(false, 0)?;
	if address != Address::parse(EXPECTED_ADDRESS)? {
		return Err(format!("unexpected address {address}, expected {EXPECTED_ADDRESS}").into());
	}

	// What an online host would supply: two coins of the account, a payment, and change.
	let mut txid = [
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
		0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
		0x1e, 0x1f,
	];
	// Written above as wallets and block explorers display it; `Input` takes the reverse.
	txid.reverse();
	let coin =
		Input { txid, vout: 0, amount: 60_000, sequence: 0xffff_fffd, change: false, index: 0 };
	let inputs = [coin, Input { vout: 1, amount: 50_000, index: 1, ..coin }];
	let outputs = [
		Output { address: Address::parse(RECIPIENT)?, amount: 80_000, change: None },
		Output { address: account.address(true, 0)?, amount: 29_000, change: Some(0) },
	];
	let tx = Transaction::new(2, 0, &inputs, &outputs)?;

	// A policy derived from the transaction would approve its own input.
	let allowed_recipients = [Address::parse(RECIPIENT)?];
	let policy = Policy {
		recipients: Some(&allowed_recipients),
		max_amount: 100_000,
		max_fee: 2_000,
		max_inputs: 10,
		max_outputs: 2,
		max_change_index: 20,
	};
	let mut witnesses = [Witness::Empty; 2];
	account.sign(&tx, &policy, &mut witnesses)?;

	let mut encoded = vec![0; tx.signed_len(&witnesses)?];
	let len = tx.encode_signed(&witnesses, &mut encoded)?;
	if len != encoded.len() {
		return Err(format!(
			"encode_signed wrote {len} bytes, signed_len predicted {}",
			encoded.len()
		)
		.into());
	}

	// Back to the displayed byte order.
	let mut txid = tx.txid()?;
	txid.reverse();

	println!("address\t{address}");
	println!("fee\t{}", tx.fee());
	println!("txid\t{}", Hex(&txid));
	println!("signed\t{}", Hex(&encoded));
	Ok(())
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		for byte in self.0 {
			core::fmt::Write::write_fmt(f, format_args!("{byte:02x}"))?;
		}
		Ok(())
	}
}
