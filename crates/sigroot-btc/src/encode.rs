use sha2::{Digest, Sha256};

use crate::Error;

pub(crate) trait Sink {
	fn put(&mut self, bytes: &[u8]) -> Result<(), Error>;
}

#[derive(Default)]
pub(crate) struct Counter(pub(crate) usize);

impl Sink for Counter {
	fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
		self.0 = self.0.checked_add(bytes.len()).ok_or(Error::LimitExceeded)?;
		Ok(())
	}
}

pub(crate) struct SliceSink<'a> {
	buf: &'a mut [u8],
	len: usize,
}

impl<'a> SliceSink<'a> {
	pub(crate) const fn new(buf: &'a mut [u8]) -> Self {
		Self { buf, len: 0 }
	}

	pub(crate) const fn len(&self) -> usize {
		self.len
	}
}

impl Sink for SliceSink<'_> {
	fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
		let end = self.len.checked_add(bytes.len()).ok_or(Error::BufferTooSmall)?;
		self.buf.get_mut(self.len..end).ok_or(Error::BufferTooSmall)?.copy_from_slice(bytes);
		self.len = end;
		Ok(())
	}
}

impl Sink for Sha256 {
	fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
		self.update(bytes);
		Ok(())
	}
}

/// SHA-256 of what `write` produces.
pub(crate) fn sha256(
	write: impl FnOnce(&mut dyn Sink) -> Result<(), Error>,
) -> Result<[u8; 32], Error> {
	let mut hasher = Sha256::new();
	write(&mut hasher)?;
	Ok(hasher.finalize().into())
}

/// Double SHA-256 of what `write` produces.
pub(crate) fn hash(
	write: impl FnOnce(&mut dyn Sink) -> Result<(), Error>,
) -> Result<[u8; 32], Error> {
	Ok(Sha256::digest(sha256(write)?).into())
}

/// BIP-340 tagged hash of what `write` produces.
pub(crate) fn tagged_hash(
	tag: &[u8],
	write: impl FnOnce(&mut dyn Sink) -> Result<(), Error>,
) -> Result<[u8; 32], Error> {
	let tag = Sha256::digest(tag);
	sha256(|s| {
		s.put(&tag)?;
		s.put(&tag)?;
		write(s)
	})
}

/// Variable-length integer used for counts and lengths.
pub(crate) fn compact_size(s: &mut dyn Sink, n: usize) -> Result<(), Error> {
	if let Ok(n) = u8::try_from(n)
		&& n < 0xfd
	{
		s.put(&[n])
	} else if let Ok(n) = u16::try_from(n) {
		s.put(&[0xfd])?;
		s.put(&n.to_le_bytes())
	} else {
		// More than 2^32 items do not fit in a block.
		s.put(&[0xfe])?;
		s.put(&u32::try_from(n).map_err(|_| Error::LimitExceeded)?.to_le_bytes())
	}
}

/// What `write` produces, prefixed with its length.
pub(crate) fn prefixed(
	s: &mut dyn Sink,
	write: &dyn Fn(&mut dyn Sink) -> Result<(), Error>,
) -> Result<(), Error> {
	let mut counter = Counter::default();
	write(&mut counter)?;
	compact_size(s, counter.0)?;
	write(s)
}
