use crate::{AeadId, err::Res};

pub type SequenceNumber = u64;

pub(crate) fn next_sequence(counter: SequenceNumber) -> Res<SequenceNumber> {
    counter.checked_add(1).ok_or(crate::Error::Internal)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Encrypt,
    Decrypt,
}

pub trait Decrypt {
    /// Get the AEAD that is in use.
    fn alg(&self) -> AeadId;
    /// Open a sealed ciphertext.
    fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
        let mut pt = ct.to_vec();
        let outlen = self.open_in_place(aad, &mut pt)?.len();
        debug_assert_eq!(outlen + self.alg().n_t(), ct.len());
        pt.truncate(outlen);
        Ok(pt)
    }
    /// Open ciphertext in place.
    ///
    /// The return value is the plaintext part, which is truncated
    /// from the input by [`Self::alg()`]`.n_t()` bytes.
    fn open_in_place<'a>(&mut self, aad: &[u8], ct: &'a mut [u8]) -> Res<&'a [u8]>;
}

pub trait Encrypt {
    /// Get the AEAD that is in use.
    fn alg(&self) -> AeadId;

    /// Seal plaintext to create ciphertext.
    fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
        let mut ct = pt.to_vec();
        ct.resize(pt.len() + self.alg().n_t(), 0);
        let outlen = self.seal_in_place(aad, &mut ct)?.len();
        debug_assert_eq!(ct.len(), outlen);
        Ok(ct)
    }

    /// Seal plaintext in place, placing the AEAD tag at the end.
    ///
    /// This requires that the plaintext be padded by an additional
    /// [`Self::alg()`]`.n_t()` bytes.  The return value is the encrypted part.
    fn seal_in_place<'a>(&mut self, aad: &[u8], pt: &'a mut [u8]) -> Res<&'a [u8]>;
}

#[test]
fn sequence_exhaustion() {
    assert_eq!(
        next_sequence(SequenceNumber::MAX - 1).unwrap(),
        SequenceNumber::MAX
    );
    assert!(matches!(
        next_sequence(SequenceNumber::MAX),
        Err(crate::Error::Internal)
    ));
}
