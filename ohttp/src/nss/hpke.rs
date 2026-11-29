use std::{
    convert::TryFrom,
    ops::Deref,
    os::raw::c_uint,
    ptr::{addr_of_mut, null, null_mut},
};

use log::{log_enabled, trace};
pub use sys::{HpkeAeadId as AeadId, HpkeKdfId as KdfId, HpkeKemId as KemId};

use super::{
    super::hpke::{Aead, Kdf, Kem},
    err::{Error, sec::SEC_ERROR_INVALID_ARGS, secstatus_to_res},
    p11::{Item, PrivateKey, PublicKey, Slot, SymKey, sys},
};
use crate::{
    crypto::{Decrypt, Encrypt},
    err::Res,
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

    pub fn supported(self) -> bool {
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_ValidateParameters(
                KemId::Type::from(u16::from(self.kem)),
                KdfId::Type::from(u16::from(self.kdf)),
                AeadId::Type::from(u16::from(self.aead)),
            )
        })
        .is_ok()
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

pub trait Exporter {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey>;
}

unsafe fn destroy_hpke_context(cx: *mut sys::HpkeContext) {
    unsafe {
        sys::PK11_HPKE_DestroyContext(cx, sys::PRBool::from(true));
    }
}

scoped_ptr!(HpkeContext, sys::HpkeContext, destroy_hpke_context);

impl HpkeContext {
    fn new(config: Config) -> Res<Self> {
        let ptr = unsafe {
            sys::PK11_HPKE_NewContext(
                KemId::Type::from(u16::from(config.kem)),
                KdfId::Type::from(u16::from(config.kdf)),
                AeadId::Type::from(u16::from(config.aead)),
                null_mut(),
                null(),
            )
        };
        Self::from_ptr(ptr)
    }
}

unsafe impl Send for HpkeContext {}

impl Exporter for HpkeContext {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        let mut out: *mut sys::PK11SymKey = null_mut();
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_ExportSecret(
                self.ptr,
                &Item::wrap(info),
                c_uint::try_from(len).unwrap(),
                &raw mut out,
            )
        })?;
        SymKey::from_ptr(out)
    }
}

#[allow(clippy::module_name_repetitions)]
pub struct HpkeS {
    context: HpkeContext,
    config: Config,
}

impl HpkeS {
    /// Create a new context that uses the KEM mode for sending.
    pub fn new(config: Config, pk_r: &PublicKey, info: &[u8]) -> Res<Self> {
        let context = HpkeContext::new(config)?;
        // NSS handles sender key material for the selected KEM. Hybrid KEMs require null keys.
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_SetupS(
                context.ptr(),
                null(),
                null_mut(),
                pk_r.ptr(),
                &Item::wrap(info),
            )
        })?;
        Ok(Self { context, config })
    }

    pub fn config(&self) -> Config {
        self.config
    }

    /// Get the encapsulated KEM secret.
    pub fn enc(&self) -> Res<Vec<u8>> {
        let v = unsafe { sys::PK11_HPKE_GetEncapPubKey(self.context.ptr()) };
        let r = unsafe { v.as_ref() }.ok_or_else(|| Error::from(SEC_ERROR_INVALID_ARGS))?;
        // This is just an alias, so we can't use `Item`.
        let len = usize::try_from(r.len).unwrap();
        let slc = unsafe { std::slice::from_raw_parts(r.data, len) };
        Ok(Vec::from(slc))
    }
}

impl Encrypt for HpkeS {
    fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
        let mut out: *mut sys::SECItem = null_mut();
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_Seal(
                self.context.ptr(),
                &Item::wrap(aad),
                &Item::wrap(pt),
                &raw mut out,
            )
        })?;
        let v = Item::from_ptr(out)?;
        Ok(unsafe { v.into_vec() })
    }

    fn alg(&self) -> Aead {
        self.config.aead()
    }
}

impl Exporter for HpkeS {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        self.context.export(info, len)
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
    context: HpkeContext,
    config: Config,
}

impl HpkeR {
    /// Create a new context that uses the KEM mode for sending.
    #[allow(clippy::similar_names)]
    pub fn new(
        config: Config,
        pk_r: &PublicKey,
        sk_r: &PrivateKey,
        enc: &[u8],
        info: &[u8],
    ) -> Res<Self> {
        let context = HpkeContext::new(config)?;
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_SetupR(
                context.ptr(),
                pk_r.ptr(),
                sk_r.ptr(),
                &Item::wrap(enc),
                &Item::wrap(info),
            )
        })?;
        Ok(Self { context, config })
    }

    pub fn config(&self) -> Config {
        self.config
    }

    pub fn decode_public_key(kem: Kem, k: &[u8]) -> Res<PublicKey> {
        // NSS uses a context for this, but we don't want that, but a dummy one works fine.
        let context = HpkeContext::new(Config {
            kem,
            ..Config::default()
        })?;
        let mut ptr: *mut sys::SECKEYPublicKey = null_mut();
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_Deserialize(
                context.ptr(),
                k.as_ptr(),
                c_uint::try_from(k.len()).unwrap(),
                &raw mut ptr,
            )
        })?;
        PublicKey::from_ptr(ptr)
    }
}

impl Decrypt for HpkeR {
    fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
        let mut out: *mut sys::SECItem = null_mut();
        secstatus_to_res(unsafe {
            sys::PK11_HPKE_Open(
                self.context.ptr(),
                &Item::wrap(aad),
                &Item::wrap(ct),
                &raw mut out,
            )
        })?;
        let v = Item::from_ptr(out)?;
        Ok(unsafe { v.into_vec() })
    }

    fn alg(&self) -> Aead {
        self.config.aead()
    }
}

impl Exporter for HpkeR {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        self.context.export(info, len)
    }
}

impl Deref for HpkeR {
    type Target = Config;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

/// The OID of the curve used by a KEM, for those KEMs where NSS can generate keys.
fn curve_oid(kem: Kem) -> Res<sys::SECOidTag::Type> {
    match kem {
        Kem::X25519Sha256 => Ok(sys::SECOidTag::SEC_OID_CURVE25519),
        Kem::P256Sha256 => Ok(sys::SECOidTag::SEC_OID_ANSIX962_EC_PRIME256V1),
        Kem::P384Sha384 => Ok(sys::SECOidTag::SEC_OID_SECG_EC_SECP384R1),
        Kem::P521Sha512 | Kem::XWing => Err(crate::Error::Unsupported),
    }
}

/// Generate a key pair for the identified KEM.
pub fn generate_key_pair(kem: Kem) -> Res<(PrivateKey, PublicKey)> {
    let curve = curve_oid(kem)?;
    let slot = Slot::internal()?;

    let oid_data = unsafe { sys::SECOID_FindOIDByTag(curve) };
    let oid = unsafe { oid_data.as_ref() }.ok_or_else(Error::internal)?;
    let oid_slc =
        unsafe { std::slice::from_raw_parts(oid.oid.data, usize::try_from(oid.oid.len).unwrap()) };
    let mut params: Vec<u8> = Vec::with_capacity(oid_slc.len() + 2);
    params.push(u8::try_from(sys::SEC_ASN1_OBJECT_ID).unwrap());
    params.push(u8::try_from(oid.oid.len).unwrap());
    params.extend_from_slice(oid_slc);

    let mut public_ptr: *mut sys::SECKEYPublicKey = null_mut();
    let mut wrapped = Item::wrap(&params);

    // Try to make an insensitive key so that we can read the key data for tracing.
    let trace_private_key =
        cfg!(feature = "unsafe-print-secrets") && log_enabled!(log::Level::Trace);
    let insensitive_secret_ptr = if trace_private_key {
        unsafe {
            sys::PK11_GenerateKeyPairWithOpFlags(
                slot.ptr(),
                sys::CK_MECHANISM_TYPE::from(sys::CKM_EC_KEY_PAIR_GEN),
                addr_of_mut!(wrapped).cast(),
                &raw mut public_ptr,
                sys::PK11_ATTR_SESSION | sys::PK11_ATTR_INSENSITIVE | sys::PK11_ATTR_PUBLIC,
                sys::CK_FLAGS::from(sys::CKF_DERIVE),
                sys::CK_FLAGS::from(sys::CKF_DERIVE),
                null_mut(),
            )
        }
    } else {
        null_mut()
    };
    assert_eq!(insensitive_secret_ptr.is_null(), public_ptr.is_null());
    let secret_ptr = if insensitive_secret_ptr.is_null() {
        unsafe {
            sys::PK11_GenerateKeyPairWithOpFlags(
                slot.ptr(),
                sys::CK_MECHANISM_TYPE::from(sys::CKM_EC_KEY_PAIR_GEN),
                addr_of_mut!(wrapped).cast(),
                &raw mut public_ptr,
                sys::PK11_ATTR_SESSION | sys::PK11_ATTR_SENSITIVE | sys::PK11_ATTR_PRIVATE,
                sys::CK_FLAGS::from(sys::CKF_DERIVE),
                sys::CK_FLAGS::from(sys::CKF_DERIVE),
                null_mut(),
            )
        }
    } else {
        insensitive_secret_ptr
    };
    assert_eq!(secret_ptr.is_null(), public_ptr.is_null());
    let sk = PrivateKey::from_ptr(secret_ptr)?;
    let pk = PublicKey::from_ptr(public_ptr)?;
    trace!("Generated key pair: sk={sk:?} pk={pk:?}");
    Ok((sk, pk))
}

#[cfg(all(test, nss_xwing_key_import))]
pub(crate) fn import_xwing_test_key(mut seed: [u8; 32]) -> Res<PrivateKey> {
    fn attribute<T>(kind: u32, value: &mut T) -> sys::CK_ATTRIBUTE {
        sys::CK_ATTRIBUTE {
            type_: sys::CK_ATTRIBUTE_TYPE::from(kind),
            pValue: std::ptr::from_mut(value).cast(),
            ulValueLen: sys::CK_ULONG::try_from(size_of::<T>()).unwrap(),
        }
    }

    let slot = Slot::internal()?;
    let mut class = sys::CK_ULONG::from(sys::CKO_PRIVATE_KEY);
    let mut kind = sys::CK_ULONG::from(sys::CKK_NSS_HYBRID_KEM);
    let mut parameters = sys::CK_ULONG::from(sys::CKP_NSS_HYBRID_KEM_MLKEM768_X25519);
    let mut token = sys::CK_BBOOL::from(false);
    let mut private = sys::CK_BBOOL::from(false);
    let mut sensitive = sys::CK_BBOOL::from(false);
    let mut decapsulate = sys::CK_BBOOL::from(true);
    let attributes = [
        attribute(sys::CKA_CLASS, &mut class),
        attribute(sys::CKA_KEY_TYPE, &mut kind),
        attribute(sys::CKA_NSS_PARAMETER_SET, &mut parameters),
        attribute(sys::CKA_TOKEN, &mut token),
        attribute(sys::CKA_PRIVATE, &mut private),
        attribute(sys::CKA_SENSITIVE, &mut sensitive),
        attribute(sys::CKA_DECAPSULATE, &mut decapsulate),
        attribute(sys::CKA_VALUE, &mut seed),
    ];
    let key = unsafe {
        sys::PK11_CreatePrivateKeyFromTemplate(
            slot.ptr(),
            attributes.as_ptr(),
            c_uint::try_from(attributes.len()).unwrap(),
            null_mut(),
        )
    };
    PrivateKey::from_ptr(key)
}

#[cfg(test)]
mod test {
    use super::{Config, HpkeContext, HpkeR, HpkeS, generate_key_pair};
    use crate::{
        crypto::{Decrypt, Encrypt},
        hpke::Aead,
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

    #[allow(clippy::similar_names)] // for sk_x and pk_x
    fn seal_open(aead: Aead) {
        // Setup
        init();
        let cfg = Config {
            aead,
            ..Config::default()
        };
        assert!(cfg.supported());
        let (sk_r, pk_r) = generate_key_pair(cfg.kem()).unwrap();

        // Send
        let mut hpke_s = HpkeS::new(cfg, &pk_r, INFO).unwrap();
        let enc = hpke_s.enc().unwrap();
        let ct = hpke_s.seal(AAD, PT).unwrap();

        // Receive
        let mut hpke_r = HpkeR::new(cfg, &pk_r, &sk_r, &enc, INFO).unwrap();
        let pt = hpke_r.open(AAD, &ct).unwrap();
        assert_eq!(&pt[..], PT);
    }

    #[test]
    fn seal_open_gcm() {
        seal_open(Aead::Aes128Gcm);
    }

    #[test]
    fn seal_open_chacha() {
        seal_open(Aead::ChaCha20Poly1305);
    }

    #[test]
    fn send_hpkecontext() {
        use std::{sync::mpsc, thread};

        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let context = HpkeContext::new(Config::default());
            tx.send(context).unwrap();
        });

        let context = rx.recv().unwrap();
        drop(context);
    }
}
