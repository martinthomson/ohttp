use crate::{Error, err::Res};

macro_rules! convert_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident {
        $($(#[$vmeta:meta])* $vname:ident $(= $val:expr)?,)*
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $vis enum $name {
            $($(#[$vmeta])* $vname $(= $val)?,)*
        }

        impl ::std::convert::TryFrom<u16> for $name {
            type Error = crate::Error;

            fn try_from(v: u16) -> Result<Self, Self::Error> {
                match v {
                    $($(#[$vmeta])*
                      x if x == $name::$vname as u16
                      => Ok($name::$vname),)*
                    _ => Err(crate::Error::Unsupported),
                }
            }
        }

        impl ::std::convert::From<$name> for u16 {
            fn from(v: $name) -> u16 {
                v as u16
            }
        }
    }
}

convert_enum! {
pub enum Kem {
    X25519Sha256 = 32,    // DHKEM(X25519, HKDF-SHA256) = 0x0020
    P256Sha256 = 16,      // DHKEM(P-256, HKDF-SHA256) = 0x0010
    P384Sha384 = 17,      // DHKEM(P-384, HKDF-SHA384) = 0x0011
    P521Sha512 = 18,      // DHKEM(P-521, HKDF-SHA512) = 0x0012
    XWing = 0x647a,       // X-Wing (MLKEM768-X25519) = 0x647a
}
}

impl Kem {
    pub(crate) fn is_preferred(self, other: Self) -> bool {
        let rank = |kem| match kem {
            Self::XWing => 0,
            Self::X25519Sha256 => 1,
            Self::P256Sha256 => 2,
            Self::P384Sha384 => 3,
            Self::P521Sha512 => 4,
        };
        rank(self) < rank(other)
    }

    #[must_use]
    pub fn n_enc(self) -> usize {
        match self {
            Self::X25519Sha256 => 32,
            Self::P256Sha256 => 65,
            Self::P384Sha384 => 97,
            Self::P521Sha512 => 133,
            Self::XWing => 1120,
        }
    }

    #[must_use]
    pub fn n_pk(self) -> usize {
        match self {
            Self::X25519Sha256 => 32,
            Self::P256Sha256 => 65,
            Self::P384Sha384 => 97,
            Self::P521Sha512 => 133,
            Self::XWing => 1216,
        }
    }
}

convert_enum! {
    pub enum Kdf {
        HkdfSha256 = 1,
        HkdfSha384 = 2,
        HkdfSha512 = 3,
    }
}

convert_enum! {
    pub enum Aead {
        Aes128Gcm = 1,
        Aes256Gcm = 2,
        ChaCha20Poly1305 = 3,
    }
}

impl Aead {
    /// The size of the key for this AEAD.
    #[must_use]
    pub fn n_k(self) -> usize {
        match self {
            Aead::Aes128Gcm => 16,
            Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 32,
        }
    }

    /// The size of the nonce for this AEAD.
    #[must_use]
    pub fn n_n(self) -> usize {
        match self {
            Aead::Aes128Gcm | Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 12,
        }
    }

    /// The size of the tag for this AEAD.
    #[must_use]
    #[allow(clippy::unused_self)] // This is only presently constant.
    pub fn n_t(self) -> usize {
        16
    }

    pub(crate) fn ciphertext_len(self, plaintext_len: usize) -> Res<usize> {
        plaintext_len.checked_add(self.n_t()).ok_or(Error::Internal)
    }
}

#[test]
fn ciphertext_len_checks_overflow() {
    let aead = Aead::Aes128Gcm;
    let max_plaintext_len = usize::MAX - aead.n_t();
    assert_eq!(aead.ciphertext_len(max_plaintext_len).unwrap(), usize::MAX);
    assert!(matches!(
        aead.ciphertext_len(max_plaintext_len + 1),
        Err(Error::Internal)
    ));
}

pub trait Exporter {
    fn export(&self, info: &[u8], len: usize) -> crate::err::Res<crate::SymKey>;
}

pub enum KeyMechanism {
    Aead(Aead),
    Hkdf,
}

/// Configuration for `Hpke`.
#[derive(Clone, Copy)]
pub struct Config {
    kem: Kem,
    kdf: Kdf,
    aead: Aead,
}

impl Config {
    #[must_use]
    pub fn new(kem: Kem, kdf: Kdf, aead: Aead) -> Self {
        Self { kem, kdf, aead }
    }

    #[must_use]
    pub fn kem(self) -> Kem {
        self.kem
    }

    #[must_use]
    pub fn kdf(self) -> Kdf {
        self.kdf
    }

    #[must_use]
    pub fn aead(self) -> Aead {
        self.aead
    }

    pub(crate) fn ciphertext_len(self, plaintext_len: usize) -> Res<usize> {
        self.aead.ciphertext_len(plaintext_len)
    }

    #[cfg(feature = "nss")]
    #[must_use]
    pub fn supported(self) -> bool {
        nss_rs::hpke::Config::try_from(self).is_ok_and(nss_rs::hpke::Config::supported)
    }

    #[cfg(not(feature = "nss"))]
    #[must_use]
    pub fn supported(self) -> bool {
        matches!(
            self.kem,
            Kem::X25519Sha256 | Kem::P256Sha256 | Kem::P384Sha384 | Kem::P521Sha512 | Kem::XWing
        ) && self.kdf == Kdf::HkdfSha256
            && matches!(
                self.aead,
                Aead::Aes128Gcm | Aead::Aes256Gcm | Aead::ChaCha20Poly1305
            )
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            kem: Kem::X25519Sha256,
            kdf: Kdf::HkdfSha256,
            aead: Aead::Aes128Gcm,
        }
    }
}
