use std::{convert::TryFrom, io::Cursor};

use byteorder::{NetworkEndian, ReadBytesExt, WriteBytesExt};

#[cfg(feature = "nss")]
use crate::nss::{
    PrivateKey, PublicKey,
    hpke::{Config as HpkeConfig, HpkeR, generate_key_pair},
};
#[cfg(feature = "rust-hpke")]
use crate::rh::hpke::{
    Config as HpkeConfig, HpkeR, PrivateKey, PublicKey, derive_key_pair, generate_key_pair,
};
use crate::{
    KeyData, KeyId,
    err::{Error, Res},
    hpke::{Aead as AeadId, Kdf, Kem},
};

/// A tuple of KDF and AEAD identifiers.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SymmetricSuite {
    kdf: Kdf,
    aead: AeadId,
}

impl SymmetricSuite {
    #[must_use]
    pub const fn new(kdf: Kdf, aead: AeadId) -> Self {
        Self { kdf, aead }
    }

    #[must_use]
    pub fn kdf(self) -> Kdf {
        self.kdf
    }

    #[must_use]
    pub fn aead(self) -> AeadId {
        self.aead
    }

    fn supported(self, kem: Kem) -> bool {
        HpkeConfig::new(kem, self.kdf, self.aead).supported()
    }
}

/// The key configuration of a server.  This can be used by both client and server.
/// An important invariant of this structure is that it does not include
/// any combination of KEM, KDF, and AEAD that is not supported.
#[allow(clippy::module_name_repetitions)]
#[derive(Debug, Clone)]
pub struct KeyConfig {
    pub(crate) key_id: KeyId,
    pub(crate) kem: Kem,
    pub(crate) symmetric: Vec<SymmetricSuite>,
    pub(crate) sk: Option<PrivateKey>,
    pub(crate) pk: PublicKey,
}

impl KeyConfig {
    /// The key identifier for this configuration.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The KEM used by this configuration.
    #[must_use]
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The symmetric suites (KDF and AEAD) supported by this configuration.
    #[must_use]
    pub fn symmetric(&self) -> &[SymmetricSuite] {
        &self.symmetric
    }

    /// The public key for this configuration.
    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// The serialized form of the public key for this configuration.
    /// This is the encoding defined for the KEM in use,
    /// which is the same as the value that appears in the encoded configuration.
    pub fn encoded_public_key(&self) -> Res<Vec<u8>> {
        self.public_key().key_data()
    }

    /// The secret key for this configuration, if present.
    /// Only configurations that are created with `new()` or `derive()` have a secret key.
    pub(crate) fn secret_key(&self) -> Option<&PrivateKey> {
        self.sk.as_ref()
    }

    /// Returns `true` if this KEM is preferred to `other`.
    pub(crate) fn is_preferred(&self, other: &Self) -> bool {
        self.kem().is_preferred(other.kem())
    }

    /// Remove unsupported symmetric suites.
    /// Fails if none of the suites are supported.
    fn strip_unsupported(symmetric: &mut Vec<SymmetricSuite>, kem: Kem) -> Res<()> {
        symmetric.retain(|s| s.supported(kem));
        if symmetric.is_empty() {
            Err(Error::Unsupported)
        } else {
            Ok(())
        }
    }

    /// Construct a configuration for the server side.
    /// # Errors
    /// If none of the symmetric suites are supported,
    /// or if key generation fails.
    pub fn new(key_id: u8, kem: Kem, mut symmetric: Vec<SymmetricSuite>) -> Res<Self> {
        Self::strip_unsupported(&mut symmetric, kem)?;
        let (sk, pk) = generate_key_pair(kem)?;
        Ok(Self {
            key_id,
            kem,
            symmetric,
            sk: Some(sk),
            pk,
        })
    }

    /// Derive a configuration for the server side from input keying material,
    /// using the `DeriveKeyPair` functionality of the HPKE KEM defined here:
    /// <https://www.ietf.org/archive/id/draft-irtf-cfrg-hpke-12.html#section-4>
    /// # Errors
    /// If none of the symmetric suites are supported,
    /// if key derivation fails,
    /// or if the crypto backend does not support key derivation.
    #[allow(unused)]
    pub fn derive(
        key_id: u8,
        kem: Kem,
        mut symmetric: Vec<SymmetricSuite>,
        ikm: &[u8],
    ) -> Res<Self> {
        #[cfg(feature = "rust-hpke")]
        {
            Self::strip_unsupported(&mut symmetric, kem)?;
            let (sk, pk) = derive_key_pair(kem, ikm)?;
            return Ok(Self {
                key_id,
                kem,
                symmetric,
                sk: Some(sk),
                pk,
            });
        }
        Err(Error::Unsupported)
    }

    /// Encode a list of key configurations.
    ///
    /// This produces the key configuration format that is used for
    /// the "application/ohttp-keys" media type.
    /// Each item in the list is written as per [`encode()`].
    ///
    /// # Panics
    /// Not as a result of this function.
    ///
    /// [`encode()`]: Self::encode
    pub fn encode_list(list: &[impl AsRef<Self>]) -> Res<Vec<u8>> {
        let mut buf = Vec::new();
        for c in list {
            let offset = buf.len();
            buf.write_u16::<NetworkEndian>(0)?;
            c.as_ref().write(&mut buf)?;
            let len = buf.len() - offset - 2;
            buf[offset] = u8::try_from(len >> 8)?;
            buf[offset + 1] = u8::try_from(len & 0xff).unwrap();
        }
        Ok(buf)
    }

    fn write(&self, buf: &mut Vec<u8>) -> Res<()> {
        buf.write_u8(self.key_id())?;
        buf.write_u16::<NetworkEndian>(u16::from(self.kem()))?;
        buf.extend_from_slice(&self.encoded_public_key()?);
        buf.write_u16::<NetworkEndian>((self.symmetric().len() * 4).try_into()?)?;
        for s in self.symmetric() {
            buf.write_u16::<NetworkEndian>(u16::from(s.kdf()))?;
            buf.write_u16::<NetworkEndian>(u16::from(s.aead()))?;
        }
        Ok(())
    }

    /// Encode into a wire format.  This shares a format with the core of ECH:
    ///
    /// ```tls-format
    /// opaque HpkePublicKey[Npk];
    /// uint16 HpkeKemId;  // Defined in I-D.irtf-cfrg-hpke
    /// uint16 HpkeKdfId;  // Defined in I-D.irtf-cfrg-hpke
    /// uint16 HpkeAeadId; // Defined in I-D.irtf-cfrg-hpke
    ///
    /// struct {
    ///   HpkeKdfId kdf_id;
    ///   HpkeAeadId aead_id;
    /// } ECHCipherSuite;
    ///
    /// struct {
    ///   uint8 key_id;
    ///   HpkeKemId kem_id;
    ///   HpkePublicKey public_key;
    ///   ECHCipherSuite cipher_suites<4..2^16-4>;
    /// } ECHKeyConfig;
    /// ```
    /// # Panics
    /// Not as a result of this function.
    pub fn encode(&self) -> Res<Vec<u8>> {
        let mut buf = Vec::new();
        self.write(&mut buf)?;
        Ok(buf)
    }

    /// Construct a configuration from the encoded server configuration.
    /// The format of `encoded_config` is the output of `Self::encode`.
    pub fn decode(mut encoded_config: &[u8]) -> Res<Self> {
        let key_id = encoded_config.read_u8()?;
        let kem = Kem::try_from(encoded_config.read_u16::<NetworkEndian>()?)?;

        let (pk_buf, mut suites) = encoded_config
            .split_at_checked(kem.n_pk())
            .ok_or(Error::Truncated)?;
        let sym_len = usize::from(suites.read_u16::<NetworkEndian>()?);
        if suites.len() < sym_len {
            return Err(Error::Truncated);
        }
        if suites.len() != sym_len || sym_len == 0 || sym_len % 4 != 0 {
            return Err(Error::Format);
        }
        // Validate the framing of recognized KEMs even when the backend cannot use them.
        let kem_config = HpkeConfig::new(kem, Kdf::HkdfSha256, AeadId::Aes128Gcm);
        if !kem_config.supported() {
            return Err(Error::Unsupported);
        }
        let pk = HpkeR::decode_public_key(kem, pk_buf)?;
        let (suites, _) = suites.as_chunks::<4>();
        let symmetric: Vec<_> = suites
            .iter()
            .filter_map(|&[k0, k1, a0, a1]| {
                let kdf = Kdf::try_from(u16::from_be_bytes([k0, k1])).ok()?;
                let aead = AeadId::try_from(u16::from_be_bytes([a0, a1])).ok()?;
                let suite = SymmetricSuite::new(kdf, aead);
                suite.supported(kem).then_some(suite)
            })
            .collect();
        if symmetric.is_empty() {
            return Err(Error::Unsupported);
        }

        Ok(Self {
            key_id,
            kem,
            symmetric,
            sk: None,
            pk,
        })
    }

    /// Decode a list of key configurations, passing each to `f`.
    /// Unsupported configurations are dropped silently.
    pub fn decode_each(mut encoded: &[u8], mut f: impl FnMut(Self)) -> Res<()> {
        while !encoded.is_empty() {
            let len = usize::from(encoded.read_u16::<NetworkEndian>()?);
            let (config, rest) = encoded.split_at_checked(len).ok_or(Error::Truncated)?;
            encoded = rest;
            match Self::decode(config) {
                Ok(config) => f(config),
                Err(Error::Unsupported) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Decode a list of key configurations.
    /// This only returns the valid and supported key configurations;
    /// unsupported configurations are dropped silently.
    pub fn decode_list(encoded_list: &[u8]) -> Res<Vec<Self>> {
        let mut configs = Vec::new();
        Self::decode_each(encoded_list, |config| configs.push(config))?;
        Ok(configs)
    }

    /// Select creates a new configuration that contains the identified symmetric suite.
    ///
    /// # Errors
    /// If the given suite is not supported by this configuration.
    pub fn select(&self, sym: SymmetricSuite) -> Res<HpkeConfig> {
        if self.symmetric().contains(&sym) {
            let config = HpkeConfig::new(self.kem(), sym.kdf(), sym.aead());
            Ok(config)
        } else {
            Err(Error::Unsupported)
        }
    }

    #[allow(clippy::similar_names)] // for kem_id and key_id
    pub(crate) fn decode_hpke_config(&self, r: &mut Cursor<&[u8]>) -> Res<HpkeConfig> {
        let key_id = r.read_u8()?;
        if key_id != self.key_id() {
            return Err(Error::KeyId);
        }
        let kem_id = Kem::try_from(r.read_u16::<NetworkEndian>()?)?;
        if kem_id != self.kem() {
            return Err(Error::InvalidKem);
        }
        let kdf_id = Kdf::try_from(r.read_u16::<NetworkEndian>()?)?;
        let aead_id = AeadId::try_from(r.read_u16::<NetworkEndian>()?)?;
        // Only accept a symmetric suite that this configuration includes.
        self.select(SymmetricSuite::new(kdf_id, aead_id))
    }
}

impl AsRef<Self> for KeyConfig {
    fn as_ref(&self) -> &Self {
        self
    }
}

#[cfg(test)]
mod test {
    use std::iter::zip;

    use super::{HpkeConfig, generate_key_pair};
    use crate::{
        Error, KeyConfig, KeyData, KeyId, SymmetricSuite,
        hpke::{Aead, Kdf, Kem},
        init,
    };

    const KEY_ID: KeyId = 1;
    const KEM: Kem = Kem::X25519Sha256;
    const SYMMETRIC: &[SymmetricSuite] = &[
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
    ];

    #[test]
    fn encode_decode_config_list() {
        const COUNT: usize = 3;
        init();

        let mut configs = Vec::with_capacity(COUNT);
        configs.resize_with(COUNT, || {
            KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()
        });

        let buf = KeyConfig::encode_list(&configs).unwrap();
        let decoded_list = KeyConfig::decode_list(&buf).unwrap();
        for (original, decoded) in zip(&configs, &decoded_list) {
            assert_eq!(decoded.key_id(), original.key_id());
            assert_eq!(decoded.kem(), original.kem());
            assert_eq!(
                decoded.encoded_public_key().unwrap(),
                original.encoded_public_key().unwrap()
            );
            assert!(decoded.secret_key().is_none());
            assert!(original.secret_key().is_some());
        }

        // Check that truncation errors in `KeyConfig::decode` are caught.
        assert!(KeyConfig::decode_list(&buf[..buf.len() - 3]).is_err());
    }

    #[test]
    fn empty_config_list() {
        let list = KeyConfig::decode_list(&[]).unwrap();
        assert!(list.is_empty());

        // A reserved KEM ID is not bad.  Note that we don't check that the data
        // following the KEM ID is even the minimum length, allowing this to be
        // zero bytes, where you need at least some bytes in a public key and some
        // bytes to identify at least one KDF and AEAD (i.e., more than 6 bytes).
        let list = KeyConfig::decode_list(&[0, 3, 0, 0, 0]).unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn bad_config_list_length() {
        init();

        // A one byte length for a config.
        let res = KeyConfig::decode_list(&[0]);
        assert!(matches!(res, Err(Error::Io(_))));
    }

    #[test]
    fn decode_bad_config() {
        init();

        let mut x25519 = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC))
            .unwrap()
            .encode()
            .unwrap();
        {
            // Truncation tests.
            let trunc = |n: usize| KeyConfig::decode(&x25519[..n]);

            // x25519, truncated inside the KEM ID.
            assert!(matches!(trunc(2), Err(Error::Io(_))));
            // ... inside the public key.
            assert!(matches!(trunc(4), Err(Error::Truncated)));
            // ... inside the length of the KDF+AEAD list.
            assert!(matches!(trunc(36), Err(Error::Io(_))));
            // ... inside the KDF+AEAD list.
            assert!(matches!(trunc(38), Err(Error::Truncated)));
        }

        // And then with an extra byte at the end.
        x25519.push(0);
        assert!(matches!(KeyConfig::decode(&x25519), Err(Error::Format)));

        x25519.truncate(37);
        x25519[35..37].fill(0);
        assert!(matches!(KeyConfig::decode(&x25519), Err(Error::Format)));
    }

    /// A decoded configuration isn't much larger than its encoding, so nor is a decoded list.
    #[test]
    fn key_config_size() {
        init();

        let config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded = config.encode().unwrap();
        assert!(size_of::<KeyConfig>() <= 2 * encoded.len());
    }

    /// Truncate the KDF+AEAD list badly.
    #[test]
    fn truncate_kdf_aead_list() {
        init();

        let mut x25519 = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC))
            .unwrap()
            .encode()
            .unwrap();
        x25519.truncate(38);
        assert_eq!(usize::from(x25519[36]), SYMMETRIC.len() * 4);
        x25519[36] = 1;
        assert!(matches!(KeyConfig::decode(&x25519), Err(Error::Format)));
    }

    /// For every KEM that the active backend supports,
    /// key generation must succeed and produce a public key of the right size.
    #[test]
    fn keygen_supported_kems() {
        init();
        let all_kems = [
            Kem::X25519Sha256,
            Kem::P256Sha256,
            Kem::P384Sha384,
            Kem::P521Sha512,
            Kem::XWing,
        ];
        // This forces a compile error if a KEM is added without updating the list above.
        for kem in all_kems {
            match kem {
                Kem::X25519Sha256
                | Kem::P256Sha256
                | Kem::P384Sha384
                | Kem::P521Sha512
                | Kem::XWing => {}
            }
        }

        let mut any_supported = false;
        for kem in all_kems {
            if !HpkeConfig::new(kem, Kdf::HkdfSha256, Aead::Aes128Gcm).supported() {
                continue;
            }
            any_supported = true;
            let (_sk, pk) = generate_key_pair(kem)
                .unwrap_or_else(|e| panic!("keygen failed for supported KEM {kem:?}: {e:?}"));
            assert_eq!(pk.key_data().unwrap().len(), kem.n_pk(), "{kem:?}");
        }
        assert!(any_supported);
    }

    #[test]
    fn new_no_supported_suites() {
        init();
        let res = KeyConfig::new(KEY_ID, KEM, Vec::new());
        assert!(matches!(res, Err(Error::Unsupported)));
    }

    #[test]
    fn derive_no_supported_suites() {
        init();
        let res = KeyConfig::derive(KEY_ID, KEM, Vec::new(), &[0; 32]);
        assert!(matches!(res, Err(Error::Unsupported)));
    }

    #[test]
    fn sha384_configurations() {
        init();
        let sha512 = SymmetricSuite::new(Kdf::HkdfSha512, Aead::Aes256Gcm);
        let advertised = [
            sha512,
            SymmetricSuite::new(Kdf::HkdfSha384, Aead::Aes256Gcm),
            SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            SymmetricSuite::new(Kdf::HkdfSha384, Aead::ChaCha20Poly1305),
            SymmetricSuite::new(Kdf::HkdfSha384, Aead::Aes128Gcm),
        ];
        for kem in [
            Kem::X25519Sha256,
            Kem::P256Sha256,
            Kem::P384Sha384,
            Kem::P521Sha512,
            Kem::XWing,
        ] {
            let suites: Vec<_> = advertised
                .into_iter()
                .filter(|suite| suite.supported(kem))
                .collect();
            if !suites.iter().any(|suite| suite.kdf() == Kdf::HkdfSha384) {
                continue;
            }
            for result in [
                KeyConfig::new(KEY_ID, kem, advertised.to_vec()),
                KeyConfig::derive(KEY_ID, kem, advertised.to_vec(), &[42; 32]),
            ] {
                // A backend can support a suite without generating or deriving its keys.
                let config = match result {
                    Ok(config) => config,
                    Err(Error::Unsupported) => continue,
                    Err(error) => panic!("failed to configure {kem:?}: {error}"),
                };
                assert_eq!(config.symmetric(), suites);
                let mut encoded = config.encode().unwrap();
                let decoded = KeyConfig::decode(&encoded).unwrap();
                assert_eq!(decoded.kem(), kem);
                assert_eq!(decoded.symmetric(), suites);
                assert_eq!(
                    decoded.encoded_public_key().unwrap(),
                    config.encoded_public_key().unwrap()
                );
                if !sha512.supported(kem) {
                    assert!(matches!(config.select(sha512), Err(Error::Unsupported)));
                }

                // Always test the reserved KDF, and test SHA-512 when unsupported.
                let mut unsupported_kdfs = vec![0u16];
                let first_sha512 = SymmetricSuite::new(Kdf::HkdfSha512, suites[0].aead());
                // Support depends on the KEM, AEAD, and backend and may change.
                // Only expect the decoder to filter SHA-512 when it is unsupported.
                if !first_sha512.supported(kem) {
                    unsupported_kdfs.push(u16::from(Kdf::HkdfSha512));
                }

                let start = encoded.len() - suites.len() * 4;
                for kdf in unsupported_kdfs {
                    encoded[start..start + 2].copy_from_slice(&kdf.to_be_bytes());
                    let decoded = KeyConfig::decode(&encoded);
                    if suites.len() == 1 {
                        assert!(matches!(decoded, Err(Error::Unsupported)));
                    } else {
                        assert_eq!(decoded.unwrap().symmetric(), &suites[1..]);
                    }
                }
            }
            if !sha512.supported(kem) {
                assert!(matches!(
                    KeyConfig::new(KEY_ID, kem, vec![sha512]),
                    Err(Error::Unsupported)
                ));
                assert!(matches!(
                    KeyConfig::derive(KEY_ID, kem, vec![sha512], &[42; 32]),
                    Err(Error::Unsupported)
                ));
            }
        }
    }

    /// A configuration with no supported symmetric suites is rejected,
    /// and dropped from a list.
    /// Reserved (0x0000) suites are never supported.
    #[test]
    fn decode_no_supported_suites() {
        init();

        let mut x25519 = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC))
            .unwrap()
            .encode()
            .unwrap();
        // Replace every suite with the reserved value of 0x0000.
        x25519[37..].fill(0);
        assert!(matches!(
            KeyConfig::decode(&x25519),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            crate::ClientRequest::from_encoded_config(&x25519),
            Err(Error::Unsupported)
        ));

        let mut list = Vec::new();
        list.extend_from_slice(&u16::try_from(x25519.len()).unwrap().to_be_bytes());
        list.extend_from_slice(&x25519);
        assert!(KeyConfig::decode_list(&list).unwrap().is_empty());
    }

    /// Suites with unknown identifiers are skipped.
    #[test]
    fn decode_unknown_suite() {
        init();

        let x25519 = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC))
            .unwrap()
            .encode()
            .unwrap();
        let suites_start = x25519.len() - size_of::<[u16; 2]>() * SYMMETRIC.len();
        for offset in [0, size_of::<u16>()] {
            let mut encoded = x25519.clone();
            let start = suites_start + offset;
            encoded[start..start + size_of::<u16>()].fill(0);
            assert_eq!(
                KeyConfig::decode(&encoded).unwrap().symmetric(),
                &SYMMETRIC[1..]
            );
        }

        let mut config = KeyConfig::new(KEY_ID, KEM, vec![SYMMETRIC[0]])
            .unwrap()
            .encode()
            .unwrap();
        config[37..41].fill(0);
        let err = KeyConfig::decode(&config).unwrap_err();
        assert!(matches!(err, Error::Unsupported));
    }
}
