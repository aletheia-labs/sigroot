use core::fmt;

use crate::{Error, Policy, Transaction, Violation, Witness};

/// Reason a transaction was not signed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
	/// The policy rejected the transaction.
	Policy(Violation),
	/// The input is invalid or the signer failed.
	Failed(Error),
}

impl From<Violation> for SignError {
	fn from(violation: Violation) -> Self {
		Self::Policy(violation)
	}
}

impl From<Error> for SignError {
	fn from(error: Error) -> Self {
		Self::Failed(error)
	}
}

impl fmt::Display for SignError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Policy(violation) => violation.fmt(f),
			Self::Failed(error) => error.fmt(f),
		}
	}
}

impl core::error::Error for SignError {}

/// Signs whole transactions.
///
/// There is no way to sign a single input, so the amounts a policy sees are the amounts that are
/// signed.
pub trait Signer {
	/// Checks `tx` with [`Policy::check`], signs every input, and writes the witnesses in the order
	/// of the inputs.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] unless `witnesses` has one element per input, the
	/// [`Violation`] if the policy rejects `tx`, and an error if the signer refuses or fails. Every
	/// element is then [`Witness::Empty`].
	fn sign(
		&self,
		tx: &Transaction<'_>,
		policy: &Policy<'_>,
		witnesses: &mut [Witness],
	) -> Result<(), SignError>;
}
