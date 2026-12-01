use crate::{AeadId, err::Res};

pub(crate) fn next_sequence(counter: u64) -> Res<u64> {
    counter.checked_add(1).ok_or(crate::Error::Internal)
}

pub trait Decrypt {
    fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>>;
    #[allow(dead_code)] // Used by stream feature.
    fn alg(&self) -> AeadId;
}

pub trait Encrypt {
    fn seal(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>>;
    #[allow(dead_code)] // Used by stream feature.
    fn alg(&self) -> AeadId;
}

#[test]
fn sequence_exhaustion() {
    assert_eq!(next_sequence(u64::MAX - 1).unwrap(), u64::MAX);
    assert!(matches!(
        next_sequence(u64::MAX),
        Err(crate::Error::Internal)
    ));
}
