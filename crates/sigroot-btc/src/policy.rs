use core::fmt;

use crate::{Address, Error, SignError, Transaction};

/// Rules a transaction must satisfy before signing. Amounts are in satoshi.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
	/// Allowed recipients, or `None` for any. Change is not subject to this list.
	pub recipients: Option<&'a [Address]>,
	/// Maximum sum of all outputs except change.
	pub max_amount: u64,
	/// Maximum fee. With `btc-bip84-v1` this holds only if the input amounts are true or the host
	/// cannot obtain a second signature over the same transaction.
	pub max_fee: u64,
	/// Maximum number of inputs.
	pub max_inputs: usize,
	/// Maximum number of outputs, including change.
	pub max_outputs: usize,
	/// Highest index on the change branch that change may use. Set it slightly above the last used
	/// index: a wallet that scans addresses in order does not find change far beyond it.
	pub max_change_index: u32,
}

/// Reason a transaction was rejected.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
	/// Too many inputs.
	Inputs,
	/// Too many outputs.
	Outputs,
	/// The same coin is spent twice.
	DuplicateInput,
	/// Fee above the limit.
	Fee,
	/// Change at an index above the limit.
	ChangeIndex,
	/// Output declared as change that does not belong to the account.
	Change,
	/// Recipient not allowed.
	Recipient,
	/// Sum sent out above the limit.
	Amount,
}

impl fmt::Display for Violation {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(match self {
			Self::Inputs => "too many inputs",
			Self::Outputs => "too many outputs",
			Self::DuplicateInput => "duplicate input",
			Self::Fee => "fee above limit",
			Self::ChangeIndex => "change index above limit",
			Self::Change => "change does not belong to the account",
			Self::Recipient => "recipient not allowed",
			Self::Amount => "amount above limit",
		})
	}
}

impl core::error::Error for Violation {}

impl Policy<'_> {
	/// Checks `tx` against this policy. `change_address` derives the signing account's own change
	/// address at an index; it must not take the address from the transaction or the host.
	///
	/// # Errors
	///
	/// Returns the first [`Violation`] found, or the error of `change_address`.
	pub fn check(
		&self,
		tx: &Transaction<'_>,
		change_address: impl Fn(u32) -> Result<Address, Error>,
	) -> Result<(), SignError> {
		// The counts come first, because they bound the work below.
		if tx.inputs().len() > self.max_inputs {
			return Err(Violation::Inputs.into());
		}
		if tx.outputs().len() > self.max_outputs {
			return Err(Violation::Outputs.into());
		}
		let mut inputs = tx.inputs();
		while let [input, rest @ ..] = inputs {
			if rest.iter().any(|other| (other.txid, other.vout) == (input.txid, input.vout)) {
				return Err(Violation::DuplicateInput.into());
			}
			inputs = rest;
		}
		if tx.fee() > self.max_fee {
			return Err(Violation::Fee.into());
		}
		let mut sent = 0_u64;
		for output in tx.outputs() {
			if let Some(index) = output.change {
				if index > self.max_change_index {
					return Err(Violation::ChangeIndex.into());
				}
				if change_address(index)? != output.address {
					return Err(Violation::Change.into());
				}
				continue;
			}
			if self.recipients.is_some_and(|allowed| !allowed.contains(&output.address)) {
				return Err(Violation::Recipient.into());
			}
			sent = sent.checked_add(output.amount).ok_or(Violation::Amount)?;
		}
		if sent > self.max_amount {
			return Err(Violation::Amount.into());
		}
		Ok(())
	}
}
