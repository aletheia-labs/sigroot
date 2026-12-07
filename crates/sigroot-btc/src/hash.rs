use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

pub(crate) fn hash160(data: &[u8]) -> [u8; 20] {
	Ripemd160::digest(Sha256::digest(data)).into()
}

pub(crate) fn sha256d(data: &[u8]) -> [u8; 32] {
	Sha256::digest(Sha256::digest(data)).into()
}
