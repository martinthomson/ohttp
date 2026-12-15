use std::{ops::Deref, sync::Arc};

use ::hpke as rust_hpke;
use ::hpke::inout::InOutBuf;
use hpke::kem::{DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512};
use log::trace;
use rust_hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::{AeadCtxR, AeadCtxS, AeadTag, AesGcm128, AesGcm256, ChaCha20Poly1305},
    kdf::{HkdfSha256, HkdfSha384},
    kem::{Kem as KemTrait, X25519HkdfSha256, XWing},
    setup_receiver, setup_sender,
};

use super::SymKey;
use crate::{
    Error, Hex, Res,
    crypto::{Decrypt, Encrypt},
    hpke::{Aead, Kdf, Kem},
};

/// Configuration for `Hpke`.
#[derive(Clone, Copy)]
pub struct Config {
    kem: Kem,
    kdf: Kdf,
    aead: Aead,
}

impl Config {
    pub fn new(kem: Kem, kdf: Kdf, aead: Aead) -> Self {
        Self { kem, kdf, aead }
    }

    pub fn kem(self) -> Kem {
        self.kem
    }

    pub fn kdf(self) -> Kdf {
        self.kdf
    }

    pub fn aead(self) -> Aead {
        self.aead
    }

    pub(crate) fn ciphertext_len(self, plaintext_len: usize) -> Res<usize> {
        self.aead.ciphertext_len(plaintext_len)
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

/// Generate the `PublicKey`/`PrivateKey` enums and the KEM-parameterized free
/// functions (`generate_key_pair`, `derive_key_pair`) plus `HpkeR::decode_public_key`
/// from a single list of the supported KEMs.  Each row is
/// `{ <ohttp Kem id>, <rust-hpke Kem type>, <enum variant> }`.
macro_rules! hpke_kems {
    { $( { $kem_id:path, $kem:path, $variant:ident } ),* $(,)? } => {
        #[allow(clippy::large_enum_variant)]
        #[derive(Clone)]
        pub enum PublicKey {
            $( $variant(Box<<$kem as KemTrait>::PublicKey>), )*
        }

        /// The keys are zeroized on drop, but moving or cloning one leaves a copy
        /// behind.  The `Arc` ensures that moving or cloning a `PrivateKey` doesn't
        /// touch the key, which is dropped with the last `PrivateKey` that uses it.
        #[derive(Clone)]
        pub enum PrivateKey {
            $( $variant(Arc<<$kem as KemTrait>::PrivateKey>), )*
        }

        impl crate::KeyData for PublicKey {
            const NAME: &'static str = "PublicKey";

            fn key_data(&self) -> Res<Vec<u8>> {
                Ok(match self {
                    $( Self::$variant(k) => Vec::from(k.to_bytes().as_slice()), )*
                })
            }
        }

        impl crate::KeyData for PrivateKey {
            const NAME: &'static str = "PrivateKey";

            fn key_data(&self) -> Res<Vec<u8>> {
                Ok(match self {
                    $( Self::$variant(k) => Vec::from(k.to_bytes().as_slice()), )*
                })
            }
        }

        impl HpkeR {
            pub fn decode_public_key(kem: Kem, k: &[u8]) -> Res<PublicKey> {
                Ok(match kem {
                    $(
                        $kem_id => {
                            let pk = <$kem as KemTrait>::PublicKey::from_bytes(k)?;
                            PublicKey::$variant(Box::new(pk))
                        }
                    )*
                })
            }
        }

        /// Generate a key pair for the identified KEM.
        #[allow(clippy::unnecessary_wraps)]
        pub fn generate_key_pair(kem: Kem) -> Res<(PrivateKey, PublicKey)> {
            let (sk, pk) = match kem {
                $(
                    $kem_id => {
                        let (sk, pk) = <$kem>::gen_keypair();
                        (PrivateKey::$variant(Arc::new(sk)), PublicKey::$variant(Box::new(pk)))
                    }
                )*
            };
            trace!("Generated key pair: sk={sk:?} pk={pk:?}");
            Ok((sk, pk))
        }

        #[allow(clippy::unnecessary_wraps)]
        pub fn derive_key_pair(kem: Kem, ikm: &[u8]) -> Res<(PrivateKey, PublicKey)> {
            let (sk, pk) = match kem {
                $(
                    $kem_id => {
                        let (sk, pk) = <$kem>::derive_keypair(ikm);
                        (PrivateKey::$variant(Arc::new(sk)), PublicKey::$variant(Box::new(pk)))
                    }
                )*
            };
            trace!("Derived key pair: sk={sk:?} pk={pk:?}");
            Ok((sk, pk))
        }
    };
}

hpke_kems! {
    { Kem::X25519Sha256, X25519HkdfSha256, X25519 },
    { Kem::P256Sha256, DhP256HkdfSha256, P256 },
    { Kem::P384Sha384, DhP384HkdfSha384, P384 },
    { Kem::P521Sha512, DhP521HkdfSha512, P521 },
    { Kem::XWing, XWing, XWing },
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:?}", Hex(self))
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:?}", Hex(self))
    }
}

/// Generate the flat `SenderContext`/`ReceiverContext` enums (one variant per
/// supported KEM×KDF×AEAD combination), their seal/open/export operations,
/// `Config::supported`, and the `HpkeS::new`/`HpkeR::new` dispatch, all from a
/// single list. Each row is
/// `{ <variant>, <ohttp Kem id>, <rust-hpke Kem type>, <ohttp Kdf id>, <rust-hpke Kdf type>, <ohttp Aead id>, <rust-hpke Aead type>, <PublicKey variant>, <PrivateKey variant> }`.
macro_rules! hpke_contexts {
    {
        $( {
            $variant:ident,
            $kem_id:path, $kem:path,
            $kdf_id:path, $kdf:path,
            $aead_id:path, $aead:path,
            $pk:path, $sk:path $(,)?
        } ),* $(,)?
    } => {
        impl Config {
            // Each alternative is generated from one complete suite.
            #[allow(clippy::unnested_or_patterns)]
            pub fn supported(self) -> bool {
                matches!(
                    (self.kem, self.kdf, self.aead),
                    $( ($kem_id, $kdf_id, $aead_id) )|*
                )
            }
        }

        enum SenderContext {
            $( $variant(Box<AeadCtxS<$aead, $kdf, $kem>>), )*
        }

        impl SenderContext {
            fn seal(&mut self, plaintext: &mut [u8], aad: &[u8]) -> Res<Vec<u8>> {
                let buf = InOutBuf::from(plaintext);
                Ok(match self {
                    $(
                        Self::$variant(context) => {
                            let tag = context.seal_inout_detached(buf, aad)?;
                            Vec::from(tag.to_bytes().as_slice())
                        }
                    )*
                })
            }

            fn export(&self, info: &[u8], out_buf: &mut [u8]) -> Res<()> {
                match self {
                    $(
                        Self::$variant(context) => {
                            context.export(info, out_buf)?;
                        }
                    )*
                }
                Ok(())
            }
        }

        impl HpkeS {
            /// Create a new context that uses the KEM mode for sending.
            pub fn new(config: Config, pk_r: &PublicKey, info: &[u8]) -> Res<Self> {
                let (context, enc) = match (config, pk_r) {
                    $(
                        (
                            Config { kem: $kem_id, kdf: $kdf_id, aead: $aead_id },
                            $pk(pk_r),
                        ) => {
                            let (enc, context) =
                                setup_sender::<$aead, $kdf, $kem>(&OpModeS::Base, pk_r, info)?;
                            (
                                SenderContext::$variant(Box::new(context)),
                                Vec::from(enc.to_bytes().as_slice()),
                            )
                        }
                    )*
                    _ => return Err(Error::InvalidKeyType),
                };
                Ok(Self {
                    context,
                    enc,
                    config,
                })
            }
        }

        enum ReceiverContext {
            $( $variant(Box<AeadCtxR<$aead, $kdf, $kem>>), )*
        }

        impl ReceiverContext {
            fn open<'a>(&mut self, ciphertext: &'a mut [u8], aad: &[u8]) -> Res<&'a [u8]> {
                Ok(match self {
                    $(
                        Self::$variant(context) => {
                            if ciphertext.len() < AeadTag::<$aead>::size() {
                                return Err(Error::Truncated);
                            }
                            let (ct, tag_slice) = ciphertext
                                .split_at_mut(ciphertext.len() - AeadTag::<$aead>::size());
                            let mut ct = InOutBuf::from(ct);
                            let tag = AeadTag::<$aead>::from_bytes(tag_slice)?;
                            context.open_inout_detached(ct.reborrow(), aad, &tag)?;
                            ct.into_out()
                        }
                    )*
                })
            }

            fn export(&self, info: &[u8], out_buf: &mut [u8]) -> Res<()> {
                match self {
                    $(
                        Self::$variant(context) => {
                            context.export(info, out_buf)?;
                        }
                    )*
                }
                Ok(())
            }
        }

        impl HpkeR {
            /// Create a new context that uses the KEM mode for receiving.
            #[allow(clippy::similar_names)]
            pub fn new(
                config: Config,
                _pk_r: &PublicKey,
                sk_r: &PrivateKey,
                enc: &[u8],
                info: &[u8],
            ) -> Res<Self> {
                let context = match (config, sk_r) {
                    $(
                        (
                            Config { kem: $kem_id, kdf: $kdf_id, aead: $aead_id },
                            $sk(sk_r),
                        ) => {
                            let enc = <$kem as KemTrait>::EncappedKey::from_bytes(enc)?;
                            let context = setup_receiver::<$aead, $kdf, $kem>(
                                &OpModeR::Base,
                                sk_r,
                                &enc,
                                info,
                            )?;
                            ReceiverContext::$variant(Box::new(context))
                        }
                    )*
                    _ => return Err(Error::InvalidKeyType),
                };
                Ok(Self { context, config })
            }
        }
    };
}

hpke_contexts! {
    { X25519Sha256Aes128, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::Aes128Gcm, AesGcm128, PublicKey::X25519, PrivateKey::X25519 },
    { X25519Sha256Aes256, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::Aes256Gcm, AesGcm256, PublicKey::X25519, PrivateKey::X25519 },
    { X25519Sha256ChaCha, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::X25519, PrivateKey::X25519 },
    { P256Sha256Aes128, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::Aes128Gcm, AesGcm128, PublicKey::P256, PrivateKey::P256 },
    { P256Sha256Aes256, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::Aes256Gcm, AesGcm256, PublicKey::P256, PrivateKey::P256 },
    { P256Sha256ChaCha, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha256, HkdfSha256, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P256, PrivateKey::P256 },
    { P384Sha256Aes128, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha256, HkdfSha256, Aead::Aes128Gcm, AesGcm128, PublicKey::P384, PrivateKey::P384 },
    { P384Sha256Aes256, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha256, HkdfSha256, Aead::Aes256Gcm, AesGcm256, PublicKey::P384, PrivateKey::P384 },
    { P384Sha256ChaCha, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha256, HkdfSha256, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P384, PrivateKey::P384 },
    { P521Sha256Aes128, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha256, HkdfSha256, Aead::Aes128Gcm, AesGcm128, PublicKey::P521, PrivateKey::P521 },
    { P521Sha256Aes256, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha256, HkdfSha256, Aead::Aes256Gcm, AesGcm256, PublicKey::P521, PrivateKey::P521 },
    { P521Sha256ChaCha, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha256, HkdfSha256, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P521, PrivateKey::P521 },
    { XWingSha256Aes128, Kem::XWing, XWing, Kdf::HkdfSha256, HkdfSha256, Aead::Aes128Gcm, AesGcm128, PublicKey::XWing, PrivateKey::XWing },
    { XWingSha256Aes256, Kem::XWing, XWing, Kdf::HkdfSha256, HkdfSha256, Aead::Aes256Gcm, AesGcm256, PublicKey::XWing, PrivateKey::XWing },
    { XWingSha256ChaCha, Kem::XWing, XWing, Kdf::HkdfSha256, HkdfSha256, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::XWing, PrivateKey::XWing },
    { X25519Sha384Aes128, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::Aes128Gcm, AesGcm128, PublicKey::X25519, PrivateKey::X25519 },
    { X25519Sha384Aes256, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::Aes256Gcm, AesGcm256, PublicKey::X25519, PrivateKey::X25519 },
    { X25519Sha384ChaCha, Kem::X25519Sha256, X25519HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::X25519, PrivateKey::X25519 },
    { P256Sha384Aes128, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::Aes128Gcm, AesGcm128, PublicKey::P256, PrivateKey::P256 },
    { P256Sha384Aes256, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::Aes256Gcm, AesGcm256, PublicKey::P256, PrivateKey::P256 },
    { P256Sha384ChaCha, Kem::P256Sha256, DhP256HkdfSha256, Kdf::HkdfSha384, HkdfSha384, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P256, PrivateKey::P256 },
    { P384Sha384Aes128, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha384, HkdfSha384, Aead::Aes128Gcm, AesGcm128, PublicKey::P384, PrivateKey::P384 },
    { P384Sha384Aes256, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha384, HkdfSha384, Aead::Aes256Gcm, AesGcm256, PublicKey::P384, PrivateKey::P384 },
    { P384Sha384ChaCha, Kem::P384Sha384, DhP384HkdfSha384, Kdf::HkdfSha384, HkdfSha384, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P384, PrivateKey::P384 },
    { P521Sha384Aes128, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha384, HkdfSha384, Aead::Aes128Gcm, AesGcm128, PublicKey::P521, PrivateKey::P521 },
    { P521Sha384Aes256, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha384, HkdfSha384, Aead::Aes256Gcm, AesGcm256, PublicKey::P521, PrivateKey::P521 },
    { P521Sha384ChaCha, Kem::P521Sha512, DhP521HkdfSha512, Kdf::HkdfSha384, HkdfSha384, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::P521, PrivateKey::P521 },
    { XWingSha384Aes128, Kem::XWing, XWing, Kdf::HkdfSha384, HkdfSha384, Aead::Aes128Gcm, AesGcm128, PublicKey::XWing, PrivateKey::XWing },
    { XWingSha384Aes256, Kem::XWing, XWing, Kdf::HkdfSha384, HkdfSha384, Aead::Aes256Gcm, AesGcm256, PublicKey::XWing, PrivateKey::XWing },
    { XWingSha384ChaCha, Kem::XWing, XWing, Kdf::HkdfSha384, HkdfSha384, Aead::ChaCha20Poly1305, ChaCha20Poly1305, PublicKey::XWing, PrivateKey::XWing },
}

pub trait Exporter {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey>;
}

#[allow(clippy::module_name_repetitions)]
pub struct HpkeS {
    context: SenderContext,
    enc: Vec<u8>,
    config: Config,
}

impl HpkeS {
    pub fn config(&self) -> Config {
        self.config
    }

    /// Get the encapsulated KEM secret.
    #[allow(clippy::unnecessary_wraps)]
    pub fn enc(&self) -> Res<Vec<u8>> {
        Ok(self.enc.clone())
    }
}

impl Encrypt for HpkeS {
    fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
        let mut buf = pt.to_owned();
        let mut tag = self.context.seal(&mut buf, aad)?;
        buf.append(&mut tag);
        Ok(buf)
    }

    fn alg(&self) -> Aead {
        self.config.aead()
    }
}

impl Exporter for HpkeS {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        let mut buf = vec![0; len];
        self.context.export(info, &mut buf)?;
        Ok(SymKey::from(buf))
    }
}

impl Deref for HpkeS {
    type Target = Config;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

#[allow(clippy::module_name_repetitions)]
pub struct HpkeR {
    context: ReceiverContext,
    config: Config,
}

impl HpkeR {
    pub fn config(&self) -> Config {
        self.config
    }
}

impl Decrypt for HpkeR {
    fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
        let mut buf = ct.to_owned();
        let pt_len = self.context.open(&mut buf, aad)?.len();
        buf.truncate(pt_len);
        Ok(buf)
    }

    fn alg(&self) -> Aead {
        self.config.aead()
    }
}

impl Exporter for HpkeR {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        let mut buf = vec![0; len];
        self.context.export(info, &mut buf)?;
        Ok(SymKey::from(buf))
    }
}

impl Deref for HpkeR {
    type Target = Config;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

#[cfg(test)]
mod test {
    use super::{
        AeadTag, AesGcm256, Config, Deserializable, Exporter, HkdfSha384, HpkeR, HpkeS, InOutBuf,
        KemTrait, OpModeR, OpModeS, PrivateKey, PublicKey, Serializable, XWing, generate_key_pair,
        setup_receiver, setup_sender,
    };
    use crate::{
        Error,
        crypto::{Decrypt, Encrypt},
        hpke::{Aead, Kdf, Kem},
        init,
    };

    const INFO: &[u8] = b"info";
    const AAD: &[u8] = b"aad";
    const PT: &[u8] = b"message";

    #[allow(clippy::similar_names)] // for sk_x and pk_x
    #[test]
    fn make() {
        init();
        let cfg = Config::default();
        let (sk_r, pk_r) = generate_key_pair(cfg.kem()).unwrap();
        let hpke_s = HpkeS::new(cfg, &pk_r, INFO).unwrap();
        let _hpke_r = HpkeR::new(cfg, &pk_r, &sk_r, &hpke_s.enc().unwrap(), INFO).unwrap();
    }

    /// A `PrivateKey` only points to the key, so moving one doesn't copy the key.
    #[test]
    fn private_key_not_inline() {
        assert!(std::mem::size_of::<PrivateKey>() <= 2 * std::mem::size_of::<usize>());
    }

    #[allow(clippy::similar_names)] // for sk_x and pk_x
    fn seal_open(aead: Aead, kem: Kem) {
        init();
        let (sk_r, pk_r) = generate_key_pair(kem).unwrap();
        for kdf in [Kdf::HkdfSha256, Kdf::HkdfSha384] {
            let cfg = Config::new(kem, kdf, aead);
            assert!(cfg.supported());

            let mut hpke_s = HpkeS::new(cfg, &pk_r, INFO).unwrap();
            let enc = hpke_s.enc().unwrap();
            let ct = hpke_s.seal(AAD, PT).unwrap();
            let mut hpke_r = HpkeR::new(cfg, &pk_r, &sk_r, &enc, INFO).unwrap();
            assert_eq!(hpke_r.open(AAD, &ct).unwrap(), PT);
            assert_eq!(
                hpke_s.export(INFO, 64).unwrap().as_ref(),
                hpke_r.export(INFO, 64).unwrap().as_ref()
            );

            // A failed open must not consume the sequence number.
            let mut hpke_r = HpkeR::new(cfg, &pk_r, &sk_r, &enc, INFO).unwrap();
            assert!(hpke_r.open(b"wrong aad", &ct).is_err());
            let mut tampered = ct.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(hpke_r.open(AAD, &tampered).is_err());
            assert_eq!(hpke_r.open(AAD, &ct).unwrap(), PT);
        }
    }

    #[test]
    fn sha512_unsupported() {
        init();
        for kem in [
            Kem::X25519Sha256,
            Kem::P256Sha256,
            Kem::P384Sha384,
            Kem::P521Sha512,
            Kem::XWing,
        ] {
            let (sk, pk) = generate_key_pair(kem).unwrap();
            let enc = HpkeS::new(
                Config::new(kem, Kdf::HkdfSha256, Aead::Aes128Gcm),
                &pk,
                INFO,
            )
            .unwrap()
            .enc()
            .unwrap();
            for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
                let cfg = Config::new(kem, Kdf::HkdfSha512, aead);
                assert!(!cfg.supported());
                assert!(matches!(
                    HpkeS::new(cfg, &pk, INFO),
                    Err(Error::InvalidKeyType)
                ));
                assert!(matches!(
                    HpkeR::new(cfg, &pk, &sk, &enc, INFO),
                    Err(Error::InvalidKeyType)
                ));
            }
        }
    }

    /// Direct hpke contexts ensure both wrapper directions really use SHA-384,
    /// rather than merely agreeing with each other on an incorrect KDF.
    #[allow(clippy::similar_names)]
    #[test]
    fn xwing_sha384_aes256_interop() {
        init();
        let cfg = Config::new(Kem::XWing, Kdf::HkdfSha384, Aead::Aes256Gcm);
        assert!(cfg.supported());
        let (sk, pk) = generate_key_pair(cfg.kem()).unwrap();
        let (PrivateKey::XWing(raw_sk), PublicKey::XWing(raw_pk)) = (&sk, &pk) else {
            panic!("expected X-Wing keys");
        };

        // Wrapper sender -> direct receiver.
        let mut sender = HpkeS::new(cfg, &pk, INFO).unwrap();
        let enc = <XWing as KemTrait>::EncappedKey::from_bytes(&sender.enc().unwrap()).unwrap();
        let mut receiver =
            setup_receiver::<AesGcm256, HkdfSha384, XWing>(&OpModeR::Base, raw_sk, &enc, INFO)
                .unwrap();
        let mut ct = sender.seal(AAD, PT).unwrap();
        let tag = AeadTag::<AesGcm256>::from_bytes(&ct.split_off(PT.len())).unwrap();
        receiver
            .open_inout_detached(InOutBuf::from(&mut ct[..]), AAD, &tag)
            .unwrap();
        assert_eq!(ct, PT);
        let mut exported = [0; 64];
        receiver.export(INFO, &mut exported).unwrap();
        assert_eq!(sender.export(INFO, 64).unwrap().as_ref(), exported);

        // Direct sender -> wrapper receiver.
        let (enc, mut sender) =
            setup_sender::<AesGcm256, HkdfSha384, XWing>(&OpModeS::Base, raw_pk, INFO).unwrap();
        let mut receiver = HpkeR::new(cfg, &pk, &sk, enc.to_bytes().as_slice(), INFO).unwrap();
        let mut ct = PT.to_vec();
        let tag = sender
            .seal_inout_detached(InOutBuf::from(&mut ct[..]), AAD)
            .unwrap();
        ct.extend_from_slice(tag.to_bytes().as_slice());
        assert!(receiver.open(b"wrong aad", &ct).is_err());
        let mut tampered = ct.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(receiver.open(AAD, &tampered).is_err());
        assert_eq!(receiver.open(AAD, &ct).unwrap(), PT);
        sender.export(INFO, &mut exported).unwrap();
        assert_eq!(receiver.export(INFO, 64).unwrap().as_ref(), exported);
    }

    #[test]
    fn seal_open_gcm() {
        seal_open(Aead::Aes128Gcm, Kem::X25519Sha256);
    }

    #[test]
    fn seal_open_gcm256() {
        seal_open(Aead::Aes256Gcm, Kem::X25519Sha256);
    }

    #[test]
    fn seal_open_chacha() {
        seal_open(Aead::ChaCha20Poly1305, Kem::X25519Sha256);
    }

    #[test]
    fn seal_open_gcm_p256() {
        seal_open(Aead::Aes128Gcm, Kem::P256Sha256);
    }

    #[test]
    fn seal_open_gcm256_p256() {
        seal_open(Aead::Aes256Gcm, Kem::P256Sha256);
    }

    #[test]
    fn seal_open_chacha_p256() {
        seal_open(Aead::ChaCha20Poly1305, Kem::P256Sha256);
    }

    #[test]
    fn seal_open_gcm_p384() {
        seal_open(Aead::Aes128Gcm, Kem::P384Sha384);
    }

    #[test]
    fn seal_open_gcm256_p384() {
        seal_open(Aead::Aes256Gcm, Kem::P384Sha384);
    }

    #[test]
    fn seal_open_chacha_p384() {
        seal_open(Aead::ChaCha20Poly1305, Kem::P384Sha384);
    }

    #[test]
    fn seal_open_gcm_p521() {
        seal_open(Aead::Aes128Gcm, Kem::P521Sha512);
    }

    #[test]
    fn seal_open_gcm256_p521() {
        seal_open(Aead::Aes256Gcm, Kem::P521Sha512);
    }

    #[test]
    fn seal_open_chacha_p521() {
        seal_open(Aead::ChaCha20Poly1305, Kem::P521Sha512);
    }

    #[test]
    fn seal_open_gcm_xwing() {
        seal_open(Aead::Aes128Gcm, Kem::XWing);
    }

    #[test]
    fn seal_open_gcm256_xwing() {
        seal_open(Aead::Aes256Gcm, Kem::XWing);
    }

    #[test]
    fn seal_open_chacha_xwing() {
        seal_open(Aead::ChaCha20Poly1305, Kem::XWing);
    }
}
