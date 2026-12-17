use nss_rs::{
    PrivateKey, PublicKey, SymKey,
    aead::AeadAlgorithms as NssAead,
    ec::Keypair,
    hpke::{
        Config as NssConfig, Exporter as _, HpkeR as NssHpkeR, HpkeS as NssHpkeS,
        KdfAlgorithm as NssKdf, KemAlgorithm as NssKem,
    },
};

use crate::{
    crypto::{Decrypt, Encrypt},
    err::{Error, Res},
    hpke::{Aead, Config, Exporter, Kdf, Kem},
};

// `nss_rs::aead::AeadAlgorithms` can't convert to `u16`,
// so implement `TryFrom` for it.
impl TryFrom<NssAead> for Aead {
    type Error = Error;
    fn try_from(v: NssAead) -> Res<Self> {
        Ok(match v {
            NssAead::Aes128Gcm => Self::Aes128Gcm,
            NssAead::Aes256Gcm => Self::Aes256Gcm,
            NssAead::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        })
    }
}

impl TryFrom<Config> for NssConfig {
    type Error = Error;
    fn try_from(v: Config) -> Res<Self> {
        Ok(Self::new(
            NssKem::try_from(u16::from(v.kem()))?,
            NssKdf::try_from(u16::from(v.kdf()))?,
            NssAead::from(v.aead()),
        ))
    }
}

impl TryFrom<NssConfig> for Config {
    type Error = Error;
    fn try_from(v: NssConfig) -> Res<Self> {
        Ok(Self::new(
            Kem::try_from(u16::from(v.kem()))?,
            Kdf::try_from(u16::from(v.kdf()))?,
            Aead::try_from(v.aead())?,
        ))
    }
}

pub struct HpkeS {
    inner: NssHpkeS,
    config: Config,
}

impl HpkeS {
    pub fn new(config: Config, pk_r: &PublicKey, info: &[u8]) -> Res<Self> {
        let inner = NssHpkeS::new(NssConfig::try_from(config)?, pk_r, info)?;
        Ok(Self { inner, config })
    }

    pub fn config(&self) -> Config {
        self.config
    }

    pub fn enc(&self) -> Res<&[u8]> {
        Ok(self.inner.enc()?)
    }
}

impl Encrypt for HpkeS {
    fn seal_in_place<'a>(&mut self, aad: &[u8], pt: &'a mut [u8]) -> Res<&'a [u8]> {
        // TODO: NSS PK11_HPKE_Seal/PK11_HPKE_Open always copy; fix that.
        let cut = pt
            .len()
            .checked_sub(self.alg().n_t())
            .ok_or(Error::Truncated)?;
        let ct = self.inner.seal(aad, &pt[..cut])?;
        pt.copy_from_slice(&ct);
        Ok(pt)
    }

    fn alg(&self) -> Aead {
        self.config().aead()
    }
}

impl Exporter for HpkeS {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        Ok(self.inner.export(info, len)?)
    }
}

pub struct HpkeR {
    inner: NssHpkeR,
    config: Config,
}

impl HpkeR {
    #[expect(clippy::similar_names, reason = "pk and sk are OK")]
    pub fn new(
        config: Config,
        pk_r: &PublicKey,
        sk_r: &PrivateKey,
        enc: &[u8],
        info: &[u8],
    ) -> Res<Self> {
        let keypair = Keypair {
            public: pk_r.clone(),
            private: sk_r.clone(),
        };
        let inner = NssHpkeR::new(NssConfig::try_from(config)?, &keypair, enc, info)?;
        Ok(Self { inner, config })
    }

    pub fn config(&self) -> Config {
        self.config
    }

    pub fn decode_public_key(kem: Kem, k: &[u8]) -> Res<PublicKey> {
        let kem = NssKem::try_from(u16::from(kem))?;
        Ok(kem.decode_public_key(k)?)
    }
}

impl Decrypt for HpkeR {
    fn open_in_place<'a>(&mut self, aad: &[u8], ct: &'a mut [u8]) -> Res<&'a [u8]> {
        // TODO: NSS PK11_HPKE_Seal/PK11_HPKE_Open always copy; fix that.
        let pt = self.inner.open(aad, ct)?;
        let ct = &mut ct[..pt.len()];
        ct.copy_from_slice(&pt);
        Ok(ct)
    }

    fn alg(&self) -> Aead {
        self.config().aead()
    }
}

impl Exporter for HpkeR {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        Ok(self.inner.export(info, len)?)
    }
}

pub fn generate_key_pair(kem: Kem) -> Res<(PrivateKey, PublicKey)> {
    let kem = nss_rs::hpke::KemAlgorithm::try_from(u16::from(kem))?;
    let Keypair { private, public } = kem.generate_key_pair()?;
    Ok((private, public))
}
