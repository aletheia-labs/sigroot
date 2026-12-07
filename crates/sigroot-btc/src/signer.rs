use crate::{Error, Transaction, Witness};

/// Rules a transaction must satisfy before signing.
///
/// There are no rules yet: a signer accepts any transaction.
#[derive(Clone, Copy, Debug)]
pub struct Policy;

/// Signs whole transactions.
///
/// There is no way to sign a single input, so the amounts a policy sees are the amounts that are
/// signed.
pub trait Signer {
	/// Checks `tx` against `policy`, signs every input, and writes the witnesses in the order of
	/// the inputs.
	///
	/// # Errors
	///
	/// Returns [`Error::InvalidLength`] unless `witnesses` has one element per input, and an error
	/// if the signer refuses or fails. Every element is then [`Witness::Empty`].
	fn sign(
		&self,
		tx: &Transaction<'_>,
		policy: &Policy,
		witnesses: &mut [Witness],
	) -> Result<(), Error>;
}
