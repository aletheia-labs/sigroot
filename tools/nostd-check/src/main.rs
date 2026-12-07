#![cfg_attr(target_os = "none", no_std, no_main)]

use core::hint::black_box;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
	abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
	abandon art";

fn run() -> Result<(), sigroot_core::Error> {
	black_box(ethereum()?);
	black_box(bitcoin()?);
	Ok(())
}

fn ethereum() -> Result<usize, sigroot_eth::Error> {
	use sigroot_eth::{
		AccessList, Address, Calls, ChainId, Eip1559Tx, Eip2930Tx, Erc20Call, Error, LegacyTx,
		Payload, PersonalMessage, Policy, Signer, U256, UncheckedPrehash, hd,
	};

	let mnemonic = hd::Mnemonic::parse(black_box(PHRASE))?;
	let key = hd::derive_from_mnemonic(&mnemonic, black_box(""), black_box(0))?;
	let recipient = key.address();
	let token = Address::parse(black_box("0x6B175474E89094C44Da98b954EedeAC495271d0F"))?;
	let chain_id = ChainId::new(black_box(1))?;

	let mut input = [0; 68];
	Erc20Call::Transfer { to: recipient, amount: U256::from(black_box(1_u64)) }
		.encode(&mut input)?;
	let tx = Eip1559Tx {
		chain_id,
		nonce: black_box(0),
		max_priority_fee_per_gas: black_box(1),
		max_fee_per_gas: black_box(10),
		gas_limit: black_box(65_000),
		to: Some(token),
		value: U256::ZERO,
		input: &input,
		access_list: AccessList::from_rlp(black_box(&[0xc0]))?,
	};
	let chains = [chain_id];
	let recipients = [recipient];
	let tokens = [token];
	let policy = Policy {
		chain_ids: &chains,
		recipients: Some(&recipients),
		max_value: Some(U256::from(black_box(0_u64))),
		max_fee: Some(black_box(1_000_000)),
		calls: Calls::Erc20 { tokens: &tokens, allow_approve: false },
	};
	policy.check(&tx).map_err(|_| Error::Unsupported)?;

	let signature = key.sign(Payload::Eip1559(&tx))?;
	let mut buf = [0; 256];
	let len = tx.encode_signed(&signature, &mut buf)?;
	let (decoded, signature) =
		Eip1559Tx::decode_signed(black_box(buf.get(..len).ok_or(Error::BufferTooSmall)?))?;
	key.public_key().verify(Payload::Eip1559(&decoded), &signature)?;

	let legacy = LegacyTx {
		chain_id,
		nonce: black_box(1),
		gas_price: black_box(1),
		gas_limit: black_box(21_000),
		to: Some(recipient),
		value: U256::from(black_box(1_u64)),
		input: &[],
	};
	let signature = key.sign(Payload::Legacy(&legacy))?;
	let len = legacy.encode_signed(&signature, &mut buf)?;
	LegacyTx::decode_signed(black_box(buf.get(..len).ok_or(Error::BufferTooSmall)?))?;

	let eip2930 = Eip2930Tx {
		chain_id,
		nonce: black_box(2),
		gas_price: black_box(1),
		gas_limit: black_box(21_000),
		to: Some(recipient),
		value: U256::ZERO,
		input: &[],
		access_list: AccessList::EMPTY,
	};
	let signature = key.sign(Payload::Eip2930(&eip2930))?;
	let len = eip2930.encode_signed(&signature, &mut buf)?;
	Eip2930Tx::decode_signed(black_box(buf.get(..len).ok_or(Error::BufferTooSmall)?))?;

	let message = PersonalMessage::new(black_box(b"sigroot"));
	let signature = key.sign(Payload::PersonalMessage(&message))?;
	signature.recover(Payload::PersonalMessage(&message))?;
	key.sign(Payload::UncheckedPrehash(&UncheckedPrehash(black_box([1; 32]))))?;

	Ok(black_box(len))
}

fn bitcoin() -> Result<usize, sigroot_btc::Error> {
	use sigroot_btc::{
		Address, Error, Input, Output, Policy, SignError, Signer, Transaction, Witness, hd,
	};

	fn pay(
		account: &impl Signer,
		receiving: Address,
		change: Address,
		buf: &mut [u8],
	) -> Result<usize, Error> {
		let recipients = [
			Address::parse(black_box("1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo"))?,
			Address::parse(black_box("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"))?,
			receiving,
		];
		let coin = Input {
			txid: black_box([1; 32]),
			vout: black_box(0),
			amount: black_box(10_000),
			sequence: black_box(u32::MAX),
			change: black_box(false),
			index: black_box(0),
		};
		let inputs = [coin, Input { vout: black_box(1), ..coin }];
		let payment = |address| Output { address, amount: black_box(1_000), change: None };
		let [first, second, third] = recipients.map(payment);
		let change = Output { address: change, amount: black_box(16_000), change: Some(0) };
		let outputs = [first, second, third, change];
		let tx = Transaction::new(black_box(2), black_box(0), &inputs, &outputs)?;
		let policy = Policy {
			recipients: Some(&recipients),
			max_amount: black_box(3_000),
			max_fee: black_box(1_000),
			max_inputs: black_box(2),
			max_outputs: black_box(4),
			max_change_index: black_box(0),
		};
		let mut witnesses = [Witness::Empty; 2];
		account.sign(&tx, &policy, &mut witnesses).map_err(|error| match error {
			SignError::Failed(error) => error,
			SignError::Policy(_) => Error::Unsupported,
		})?;
		black_box(tx.txid()?);
		tx.encode_signed(&witnesses, buf)
	}

	let seed = hd::Mnemonic::parse(black_box(PHRASE))?.to_seed(black_box(""))?;
	let mut buf = [0; 600];
	let account = hd::Bip84Account::from_seed(&seed, black_box(0))?;
	let p2wpkh = pay(&account, account.address(false, 0)?, account.address(true, 0)?, &mut buf)?;
	black_box(&buf);
	let account = hd::Bip86Account::from_seed(&seed, black_box(0))?;
	let taproot = pay(&account, account.address(false, 0)?, account.address(true, 0)?, &mut buf)?;
	black_box(&buf);
	Ok(black_box(p2wpkh.max(taproot)))
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
	#[allow(clippy::empty_loop)]
	loop {}
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
	let _ = black_box(run());
	#[allow(clippy::empty_loop)]
	loop {}
}

#[cfg(not(target_os = "none"))]
fn main() {
	let _ = black_box(run());
}
