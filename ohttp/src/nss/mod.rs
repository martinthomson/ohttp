#![allow(clippy::incompatible_msrv)] // This feature needs 1.70

pub mod aead;
pub mod hkdf;
pub mod hpke;

pub use nss_rs::{PrivateKey, PublicKey, SymKey, init};

use crate::{KeyData, Res};

pub fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0; n];
    nss_rs::randomize(&mut buf);
    buf
}

impl KeyData for PublicKey {
    const NAME: &'static str = "PublicKey";
    fn key_data(&self) -> Res<Vec<u8>> {
        Ok(self.key_data()?.to_vec())
    }
}

impl KeyData for PrivateKey {
    const NAME: &'static str = "PrivateKey";
    fn key_data(&self) -> Res<Vec<u8>> {
        Ok(self.key_data()?)
    }
}

impl KeyData for SymKey {
    const NAME: &'static str = "SymKey";
    fn key_data(&self) -> Res<Vec<u8>> {
        Ok(self.key_data()?.to_vec())
    }
}
