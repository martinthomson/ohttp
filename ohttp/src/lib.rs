#![deny(warnings, clippy::pedantic)]
#![allow(clippy::missing_errors_doc)] // I'm too lazy
#![cfg_attr(
    not(all(feature = "client", feature = "server")),
    allow(dead_code, unused_imports)
)]
#[cfg(all(feature = "nss", feature = "rust-hpke"))]
compile_error!("features \"nss\" and \"rust-hpke\" are mutually incompatible");

mod config;
mod crypto;
mod err;
pub mod hpke;
#[cfg(feature = "nss")]
mod nss;
#[cfg(feature = "rust-hpke")]
mod rand;
#[cfg(feature = "rust-hpke")]
mod rh;
#[cfg(feature = "stream")]
pub mod stream;

use std::{cmp::max, fmt::Write, io::Cursor, mem::size_of};

use byteorder::{NetworkEndian, WriteBytesExt};
use crypto::{Decrypt, Encrypt};
use log::trace;

#[cfg(feature = "nss")]
use crate::nss::{
    PublicKey, SymKey,
    aead::{Aead, Mode, NONCE_LEN},
    fill_random,
    hkdf::Hkdf,
    hpke::{Config as HpkeConfig, Exporter, HpkeR, HpkeS},
};
#[cfg(feature = "stream")]
use crate::stream::{ClientRequest as StreamClient, ServerRequest as ServerRequestStream};
pub use crate::{
    config::{KeyConfig, SymmetricSuite},
    err::Error,
};
use crate::{err::Res, hpke::Aead as AeadId};
#[cfg(feature = "rust-hpke")]
use crate::{
    rand::fill_random,
    rh::{
        SymKey,
        aead::{Aead, Mode, NONCE_LEN},
        hkdf::Hkdf,
        hpke::{Config as HpkeConfig, Exporter, HpkeR, HpkeS, PublicKey},
    },
};

/// The request header is a `KeyId` and 2 each for KEM, KDF, and AEAD identifiers
const REQUEST_HEADER_LEN: usize = size_of::<KeyId>() + 6;
const INFO_REQUEST: &[u8] = b"message/bhttp request";
const LABEL_RESPONSE: &[u8] = b"message/bhttp response";
const INFO_KEY: &[u8] = b"key";
const INFO_NONCE: &[u8] = b"nonce";
/// The largest response nonce across the supported AEADs.
const MAX_ENTROPY: usize = 32;

/// The type of a key identifier.
pub type KeyId = u8;

pub fn init() {
    #[cfg(feature = "nss")]
    nss::init();
}

/// Construct the info parameter we use to initialize an `HpkeS` instance.
fn build_info(label: &[u8], key_id: KeyId, config: HpkeConfig) -> Res<Vec<u8>> {
    let mut info = Vec::with_capacity(label.len() + 1 + REQUEST_HEADER_LEN);
    info.extend_from_slice(label);
    info.push(0);
    info.write_u8(key_id)?;
    info.write_u16::<NetworkEndian>(u16::from(config.kem()))?;
    info.write_u16::<NetworkEndian>(u16::from(config.kdf()))?;
    info.write_u16::<NetworkEndian>(u16::from(config.aead()))?;
    trace!("HPKE info: {}", Hex(&info));
    Ok(info)
}

/// This is the sort of information we expect to receive from the receiver.
/// This might not be necessary if we agree on a format.
#[cfg(feature = "client")]
pub struct ClientRequest {
    key_id: KeyId,
    config: HpkeConfig,
    pk: PublicKey,
}

#[cfg(feature = "client")]
impl ClientRequest {
    /// Construct a `ClientRequest` from a specific `KeyConfig` instance.
    pub fn from_config(config: &mut KeyConfig) -> Res<Self> {
        // TODO(mt) choose the best config, not just the first.
        let selected = config.select(config.symmetric()[0])?;
        Ok(Self {
            key_id: config.key_id(),
            config: selected,
            pk: config.public_key().clone(),
        })
    }

    /// Reads an encoded configuration and constructs a single use client sender.
    /// See `KeyConfig::decode` for the structure details.
    pub fn from_encoded_config(encoded_config: &[u8]) -> Res<Self> {
        Self::from_decoded_config(KeyConfig::decode(encoded_config)?)
    }

    /// Constructs a single-use client sender from the highest-priority supported KEM
    /// in an encoded list. Configurations with the same KEM retain their advertised order.
    /// See `KeyConfig::decode_list` for the structure details.
    pub fn from_encoded_config_list(encoded_config_list: &[u8]) -> Res<Self> {
        let mut preferred: Option<KeyConfig> = None;
        KeyConfig::decode_each(encoded_config_list, |config| {
            if preferred
                .as_ref()
                .is_none_or(|current| config.is_preferred(current))
            {
                preferred = Some(config);
            }
        })?;
        Self::from_decoded_config(preferred.ok_or(Error::Unsupported)?)
    }

    fn from_decoded_config(config: KeyConfig) -> Res<Self> {
        Ok(Self {
            key_id: config.key_id(),
            config: config.select(config.symmetric()[0])?,
            pk: config.pk,
        })
    }

    /// Encapsulate a request.  This consumes this object.
    /// This produces a response handler and the bytes of an encapsulated request.
    pub fn encapsulate(self, request: &[u8]) -> Res<(Vec<u8>, ClientResponse)> {
        let ciphertext_len = self.config.ciphertext_len(request.len())?;
        // Build the info, which contains the message header.
        let info = build_info(INFO_REQUEST, self.key_id, self.config)?;
        let mut hpke = HpkeS::new(self.config, &self.pk, &info)?;

        let header = Vec::from(&info[INFO_REQUEST.len() + 1..]);
        debug_assert_eq!(header.len(), REQUEST_HEADER_LEN);

        let extra = hpke.config().kem().n_enc() + ciphertext_len;
        let expected_len = header.len() + extra;

        let mut enc_request = header;
        enc_request.reserve_exact(extra);

        let enc = hpke.enc()?;
        enc_request.extend_from_slice(&enc);

        let mut ct = hpke.seal(&[], request)?;
        enc_request.append(&mut ct);

        debug_assert_eq!(expected_len, enc_request.len());
        Ok((enc_request, ClientResponse::new(hpke, enc)))
    }

    #[cfg(feature = "stream")]
    pub fn encapsulate_stream<S>(self, dst: S) -> Res<StreamClient<S>> {
        StreamClient::start(dst, self.config, self.key_id, &self.pk)
    }
}

/// A server can handle multiple requests.
/// It holds a single key pair and can generate a configuration.
/// (A more complex server would have multiple key pairs. This is simple.)
#[cfg(feature = "server")]
#[derive(Debug, Clone)]
pub struct Server {
    config: KeyConfig,
}

#[cfg(feature = "server")]
impl Server {
    /// Create a new server configuration.
    /// # Panics
    /// If the configuration doesn't include a private key.
    pub fn new(config: KeyConfig) -> Res<Self> {
        assert!(config.secret_key().is_some());
        Ok(Self { config })
    }

    /// Get the configuration that this server uses.
    #[must_use]
    pub fn config(&self) -> &KeyConfig {
        &self.config
    }

    /// Remove encapsulation on a request.
    /// # Panics
    /// Not as a consequence of this code, but Rust won't know that for sure.
    pub fn decapsulate(&self, enc_request: &[u8]) -> Res<(Vec<u8>, ServerResponse)> {
        if enc_request.len() <= REQUEST_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let (header, payload) = enc_request.split_at(REQUEST_HEADER_LEN);
        let config = self.config.decode_hpke_config(&mut Cursor::new(header))?;
        let (enc, ciphertext) = payload
            .split_at_checked(config.kem().n_enc())
            .ok_or(Error::Truncated)?;

        let mut info = [0; INFO_REQUEST.len() + 1 + REQUEST_HEADER_LEN];
        info[..INFO_REQUEST.len()].copy_from_slice(INFO_REQUEST);
        info[INFO_REQUEST.len() + 1..].copy_from_slice(header);
        trace!("HPKE info: {}", Hex(&info));
        let mut hpke = HpkeR::new(
            config,
            self.config.public_key(),
            self.config.secret_key().unwrap(),
            enc,
            &info,
        )?;
        let request = hpke.open(&[], ciphertext)?;
        Ok((request, ServerResponse::new(&hpke, enc)?))
    }

    /// Remove encapsulation on a streamed request.
    #[cfg(feature = "stream")]
    pub fn decapsulate_stream<S>(self, src: S) -> ServerRequestStream<S> {
        ServerRequestStream::new(self.config, src)
    }
}

fn entropy(config: HpkeConfig) -> usize {
    max(config.aead().n_n(), config.aead().n_k())
}

fn export_secret<E: Exporter>(exp: &E, label: &[u8], cfg: HpkeConfig) -> Res<SymKey> {
    exp.export(label, entropy(cfg))
}

fn make_aead(mode: Mode, cfg: HpkeConfig, secret: &SymKey, enc: &[u8], nonce: &[u8]) -> Res<Aead> {
    let mut salt = [0; hpke::Kem::XWing.n_enc() + MAX_ENTROPY];
    let salt = salt
        .get_mut(..enc.len() + nonce.len())
        .ok_or(Error::Internal)?;
    let (enc_salt, nonce_salt) = salt.split_at_mut(enc.len());
    enc_salt.copy_from_slice(enc);
    nonce_salt.copy_from_slice(nonce);

    let (key, nonce_base) = Hkdf::new(cfg.kdf()).response_key(salt, secret, cfg.aead())?;
    trace!(
        "Response HKDF: salt={} secret={secret:?} key={key:?}",
        Hex(salt)
    );

    Aead::new(mode, cfg.aead(), &key, nonce_base)
}

/// An object for encapsulating responses.
/// The only way to obtain one of these is through `Server::decapsulate()`.
#[cfg(feature = "server")]
pub struct ServerResponse {
    response_nonce: [u8; MAX_ENTROPY],
    nonce_len: usize,
    aead: Aead,
}

#[cfg(feature = "server")]
impl ServerResponse {
    fn new(hpke: &HpkeR, enc: &[u8]) -> Res<Self> {
        let nonce_len = entropy(hpke.config());
        let mut response_nonce = [0; MAX_ENTROPY];
        let nonce = response_nonce.get_mut(..nonce_len).ok_or(Error::Internal)?;
        fill_random(nonce);
        let aead = make_aead(
            Mode::Encrypt,
            hpke.config(),
            &export_secret(hpke, LABEL_RESPONSE, hpke.config())?,
            enc,
            nonce,
        )?;
        Ok(Self {
            response_nonce,
            nonce_len,
            aead,
        })
    }

    /// Consume this object by encapsulating a response.
    pub fn encapsulate(mut self, response: &[u8]) -> Res<Vec<u8>> {
        self.aead
            .seal_with_prefix(&[], response, &self.response_nonce[..self.nonce_len])
    }
}

#[cfg(feature = "server")]
impl std::fmt::Debug for ServerResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerResponse")
    }
}

/// An object for decapsulating responses.
/// The only way to obtain one of these is through `ClientRequest::encapsulate()`.
#[cfg(feature = "client")]
pub struct ClientResponse {
    hpke: HpkeS,
    enc: Vec<u8>,
}

#[cfg(feature = "client")]
impl ClientResponse {
    /// Private method for constructing one of these.
    /// Doesn't do anything because we don't have the nonce yet, so
    /// the work that can be done is limited.
    fn new(hpke: HpkeS, enc: Vec<u8>) -> Self {
        Self { hpke, enc }
    }

    /// Consume this object by decapsulating a response.
    pub fn decapsulate(self, enc_response: &[u8]) -> Res<Vec<u8>> {
        let config = self.hpke.config();
        let mid = entropy(config);
        if enc_response.len() < mid + config.aead().n_t() {
            return Err(Error::Truncated);
        }
        let (response_nonce, ct) = enc_response.split_at(mid);
        let mut aead = make_aead(
            Mode::Decrypt,
            config,
            &export_secret(&self.hpke, LABEL_RESPONSE, config)?,
            &self.enc,
            response_nonce,
        )?;
        aead.open(&[], ct) // 0 is the sequence number
    }
}

trait KeyData {
    const NAME: &'static str;
    fn key_data(&self) -> Res<Vec<u8>>;
}

struct Hex<'a, T: ?Sized>(&'a T);

impl<T: ?Sized> Hex<'_, T> {
    fn hex(f: &mut std::fmt::Formatter<'_>, data: &[u8]) -> std::fmt::Result {
        const HEX: &[u8] = b"0123456789abcdef";
        const CHUNK_SIZE: usize = 128;
        let mut chunk = [0u8; CHUNK_SIZE * 2];
        for slice in data.chunks(CHUNK_SIZE) {
            for (i, &b) in slice.iter().enumerate() {
                chunk[i * 2] = HEX[usize::from(b >> 4)];
                chunk[i * 2 + 1] = HEX[usize::from(b & 0xf)];
            }
            // SAFETY: only ASCII hex is written to the chunk
            f.write_str(unsafe { std::str::from_utf8_unchecked(&chunk[..slice.len() * 2]) })?;
        }
        Ok(())
    }
}

impl<T: KeyData> std::fmt::Debug for Hex<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(T::NAME)?;
        f.write_char('=')?;
        if cfg!(feature = "unsafe-print-secrets") {
            if let Ok(data) = self.0.key_data() {
                Self::hex(f, &data)
            } else {
                f.write_str("[error]")
            }
        } else {
            f.write_str("[opaque]")
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> std::fmt::Display for Hex<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if cfg!(feature = "unsafe-print-secrets") {
            Self::hex(f, self.0.as_ref())
        } else {
            f.write_str("[opaque]")
        }
    }
}

#[cfg(all(test, feature = "client", feature = "server"))]
mod test {
    use std::{cell::RefCell, fmt::Debug, io::ErrorKind, sync::Once};

    use log::{LevelFilter, Log, Metadata, Record, trace};

    use crate::{
        ClientRequest, Error, Hex, Hkdf, HpkeConfig, KeyConfig, KeyId, Mode, Server,
        config::SymmetricSuite,
        crypto::Decrypt,
        err::Res,
        hpke::{Aead, Kdf, Kem},
        make_aead,
    };

    pub const KEY_ID: KeyId = 1;
    pub const KEM: Kem = Kem::X25519Sha256;
    const CHACHA: SymmetricSuite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    pub const SYMMETRIC: &[SymmetricSuite] = &[
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
        CHACHA,
    ];

    pub const REQUEST: &[u8] = &[
        0x00, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0b, 0x65, 0x78, 0x61,
        0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x01, 0x2f,
    ];
    pub const RESPONSE: &[u8] = &[0x01, 0x40, 0xc8];

    thread_local! {
        static LOG: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    /// Passes everything on to `env_logger` and keeps a copy for `logged()`.
    struct TestLogger(env_logger::Logger);

    impl Log for TestLogger {
        fn enabled(&self, _metadata: &Metadata) -> bool {
            true
        }

        fn log(&self, record: &Record) {
            LOG.with_borrow_mut(|log| {
                if let Some(log) = log {
                    log.push(record.args().to_string());
                }
            });
            self.0.log(record);
        }

        fn flush(&self) {
            self.0.flush();
        }
    }

    pub fn init() {
        static LOGGER: Once = Once::new();

        crate::init();
        LOGGER.call_once(|| {
            let logger = TestLogger(env_logger::Logger::from_default_env());
            log::set_logger(Box::leak(Box::new(logger))).unwrap();
            log::set_max_level(LevelFilter::Trace);
        });
    }

    /// Runs `f` and returns what it logged on this thread.
    fn logged(f: impl FnOnce()) -> Vec<String> {
        LOG.set(Some(Vec::new()));
        f();
        LOG.take().unwrap()
    }

    pub fn make_config() -> KeyConfig {
        KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()
    }

    pub fn make_xwing_sha384_config() -> Option<KeyConfig> {
        let kem = Kem::XWing;
        let suite = SymmetricSuite::new(Kdf::HkdfSha384, Aead::Aes256Gcm);
        HpkeConfig::new(kem, suite.kdf(), suite.aead())
            .supported()
            .then(|| KeyConfig::new(KEY_ID, kem, vec![suite]).unwrap())
    }

    #[test]
    fn request_response_sha384_suites() {
        init();
        for kem in [
            Kem::X25519Sha256,
            Kem::P256Sha256,
            Kem::P384Sha384,
            Kem::P521Sha512,
            Kem::XWing,
        ] {
            for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
                let suite = SymmetricSuite::new(Kdf::HkdfSha384, aead);
                if !HpkeConfig::new(kem, suite.kdf(), aead).supported() {
                    continue;
                }
                let config = match KeyConfig::new(KEY_ID, kem, vec![suite]) {
                    Ok(config) => config,
                    // A backend can support HPKE with a KEM without generating its keys.
                    Err(Error::Unsupported) => continue,
                    Err(error) => panic!("failed to configure {kem:?}: {error}"),
                };
                let server = Server::new(config).unwrap();
                let encoded = KeyConfig::encode_list(&[server.config()]).unwrap();
                let client = ClientRequest::from_encoded_config_list(&encoded).unwrap();
                let (request, response) = client.encapsulate(REQUEST).unwrap();
                assert_eq!(&request[3..5], &u16::from(Kdf::HkdfSha384).to_be_bytes());
                let (plaintext, server_response) = server.decapsulate(&request).unwrap();
                assert_eq!(plaintext, REQUEST);
                let ciphertext = server_response.encapsulate(RESPONSE).unwrap();
                assert_eq!(response.decapsulate(&ciphertext).unwrap(), RESPONSE);
            }
        }
    }

    #[test]
    fn request_response_xwing_sha384_aes256() {
        init();
        let Some(mut config) = make_xwing_sha384_config() else {
            return;
        };
        // Adding a fallback must not override the first advertised suite.
        config
            .symmetric
            .push(SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm));
        let server = Server::new(config).unwrap();
        let client =
            ClientRequest::from_encoded_config(&server.config().encode().unwrap()).unwrap();
        let (mut request, response) = client.encapsulate(REQUEST).unwrap();
        assert_eq!(
            &request[..crate::REQUEST_HEADER_LEN],
            &[KEY_ID, 0x64, 0x7a, 0, 2, 0, 2]
        );
        let (plaintext, server_response) = server.decapsulate(&request).unwrap();
        assert_eq!(plaintext, REQUEST);
        let ciphertext = server_response.encapsulate(RESPONSE).unwrap();
        assert_eq!(response.decapsulate(&ciphertext).unwrap(), RESPONSE);

        *request.last_mut().unwrap() ^= 1;
        assert!(server.decapsulate(&request).is_err());
        *request.last_mut().unwrap() ^= 1;
        let client =
            ClientRequest::from_encoded_config(&server.config().encode().unwrap()).unwrap();
        let (other_request, response) = client.encapsulate(REQUEST).unwrap();
        let (_, other_server_response) = server.decapsulate(&other_request).unwrap();
        let mut ciphertext = other_server_response.encapsulate(RESPONSE).unwrap();
        *ciphertext.last_mut().unwrap() ^= 1;
        assert!(response.decapsulate(&ciphertext).is_err());

        // A recognized SHA-384 suite still needs to have been advertised.
        let mut restricted = server.config().clone();
        restricted.symmetric = vec![SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)];
        assert!(matches!(
            Server::new(restricted).unwrap().decapsulate(&request),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn request_response_kdf() {
        for kdf in [Kdf::HkdfSha384, Kdf::HkdfSha512] {
            request_response_suites(KEM, &[SymmetricSuite::new(kdf, Aead::Aes128Gcm)]);
        }
    }

    #[test]
    fn secrets_not_logged() {
        // Test Case 1 from <https://tools.ietf.org/html/rfc5869#appendix-A.1>,
        // with the salt split into `enc` and the response nonce.
        const SECRET: &[u8] = &[0x0b; 22];
        const ENC: &[u8] = &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        const RESPONSE_NONCE: &[u8] = &[0x08, 0x09, 0x0a, 0x0b, 0x0c];
        const KEY: &[u8] = &[
            0x61, 0x22, 0x2c, 0x33, 0xc9, 0x32, 0xd7, 0x03, 0xe6, 0xfe, 0x96, 0x0d, 0xe7, 0x6a,
            0x38, 0x83,
        ];

        struct AlwaysHex<'a, T: ?Sized>(&'a T);
        impl<T: AsRef<[u8]> + ?Sized> std::fmt::Display for AlwaysHex<'_, T> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                Hex::<T>::hex(f, self.0.as_ref())
            }
        }

        init();

        let cfg = HpkeConfig::new(KEM, Kdf::HkdfSha256, Aead::Aes128Gcm);
        let secret = Hkdf::import_ikm(SECRET).unwrap();
        let log = logged(|| {
            make_aead(Mode::Decrypt, cfg, &secret, ENC, RESPONSE_NONCE).unwrap();
        });

        for secret in [ENC, RESPONSE_NONCE, SECRET, KEY] {
            let secret = format!("{}", AlwaysHex(secret));
            assert_eq!(
                log.iter().any(|line| line.contains(&secret)),
                cfg!(feature = "unsafe-print-secrets"),
                "unexpected presence or absence of {secret} in the trace"
            );
        }
    }

    /// Make a server and a client for that server, where the client uses
    /// a symmetric suite that the server is not configured to accept.
    pub fn make_mismatched() -> (Server, ClientRequest) {
        let server_config = KeyConfig::new(KEY_ID, KEM, vec![SYMMETRIC[1]]).unwrap();
        let mut client_config = server_config.clone();
        client_config.symmetric = vec![SYMMETRIC[0]];
        let client = ClientRequest::from_config(&mut client_config).unwrap();
        (Server::new(server_config).unwrap(), client)
    }

    #[test]
    fn response_key_derivation() {
        init();
        let secret = Hkdf::import_ikm(&[0x0b; 22]).unwrap();
        let enc = [0, 1, 2, 3, 4, 5, 6, 7];
        let nonce = [8, 9, 10, 11, 12];
        // RFC 5869 example inputs with the RFC 9458 response labels.
        for (kdf, algorithm, expected) in [
            (
                Kdf::HkdfSha256,
                Aead::Aes128Gcm,
                [
                    0x60, 0xe0, 0x4d, 0x68, 0x70, 0x0b, 0x56, 0xed, 0x46, 0x4a, 0x78, 0x27, 0x64,
                    0xc1, 0x6d, 0xcc, 0x7e, 0x34, 0x50,
                ],
            ),
            (
                Kdf::HkdfSha256,
                Aead::Aes256Gcm,
                [
                    0xae, 0xf9, 0x47, 0x5f, 0x3b, 0x35, 0xb8, 0x8a, 0x8c, 0x30, 0x76, 0x2b, 0x5b,
                    0x1a, 0xd8, 0x4d, 0x58, 0xb2, 0xea,
                ],
            ),
            (
                Kdf::HkdfSha256,
                Aead::ChaCha20Poly1305,
                [
                    0xe5, 0x5a, 0xb6, 0xd5, 0xcd, 0x7e, 0x02, 0x3b, 0xf8, 0x58, 0x10, 0xd4, 0xcc,
                    0x47, 0xb8, 0xa2, 0x27, 0xbc, 0xed,
                ],
            ),
            (
                Kdf::HkdfSha384,
                Aead::Aes128Gcm,
                [
                    0x25, 0x89, 0xf5, 0x91, 0xa2, 0x39, 0x6c, 0x34, 0xc7, 0x0c, 0x6d, 0xc8, 0xf5,
                    0x21, 0x59, 0x21, 0x14, 0x0e, 0x24,
                ],
            ),
            (
                Kdf::HkdfSha512,
                Aead::Aes128Gcm,
                [
                    0xa4, 0x91, 0x44, 0x26, 0xdd, 0xc5, 0xb0, 0x88, 0xe7, 0x4f, 0x3f, 0x3d, 0xc7,
                    0x65, 0x8e, 0x4e, 0x0e, 0xb6, 0x26,
                ],
            ),
        ] {
            let cfg = HpkeConfig::new(KEM, kdf, algorithm);
            let mut seal = make_aead(Mode::Encrypt, cfg, &secret, &enc, &nonce).unwrap();
            let wire = seal.seal_with_prefix(&[], RESPONSE, &nonce).unwrap();
            assert_eq!(&wire[..nonce.len()], nonce);
            assert_eq!(&wire[nonce.len()..], expected, "{kdf:?} {algorithm:?}");

            let mut open = make_aead(Mode::Decrypt, cfg, &secret, &enc, &nonce).unwrap();
            assert_eq!(open.open(&[], &expected).unwrap(), RESPONSE);
        }
    }

    /// Run a full request/response round trip using the given KEM.
    /// Does nothing if the backend doesn't support that KEM.
    fn request_response_kem(kem: Kem) {
        request_response_suites(kem, SYMMETRIC);
    }

    fn request_response_suites(kem: Kem, suites: &[SymmetricSuite]) {
        init();

        let server_config = match KeyConfig::new(KEY_ID, kem, suites.to_vec()) {
            Ok(config) => config,
            Err(Error::Unsupported) => return,
            Err(error) => panic!("could not create {kem:?} configuration: {error}"),
        };
        round_trip_payloads(server_config, REQUEST, RESPONSE);
    }

    fn round_trip_payloads(server_config: KeyConfig, request: &[u8], response: &[u8]) {
        let kem = server_config.kem;
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("{kem:?} Config: {}", Hex(&encoded_config));

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let aead = client.config.aead();
        let (enc_request, client_response) = client.encapsulate(request).unwrap();
        trace!("Request: {}", Hex(request));
        trace!("{kem:?} Encapsulated Request: {}", Hex(&enc_request));

        let (clear, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(clear, request);

        let enc_response = server_response.encapsulate(response).unwrap();
        let overhead = aead.n_n().max(aead.n_k()) + aead.n_t();
        assert_eq!(enc_response.len(), response.len() + overhead);
        trace!("{kem:?} Encapsulated Response: {}", Hex(&enc_response));

        let opened = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(opened, response);
        trace!("Response: {}", Hex(response));
    }

    #[cfg(feature = "rust-hpke")]
    #[test]
    fn request_response_xwing_chacha() {
        init();
        let config = KeyConfig::new(KEY_ID, Kem::XWing, vec![CHACHA]).unwrap();
        round_trip_payloads(config, REQUEST, RESPONSE);
    }

    #[test]
    fn request_response() {
        request_response_kem(KEM);
        request_response_suites(KEM, &[CHACHA]);
    }

    #[test]
    fn request_response_p256() {
        request_response_kem(Kem::P256Sha256);
    }

    #[test]
    fn request_response_p384() {
        request_response_kem(Kem::P384Sha384);
    }

    #[test]
    fn request_response_p521() {
        request_response_kem(Kem::P521Sha512);
    }

    #[test]
    fn request_response_xwing() {
        request_response_kem(Kem::XWing);
    }

    #[test]
    fn empty_payload_round_trip() {
        init();
        round_trip_payloads(make_config(), &[], &[]);
    }

    #[test]
    fn two_requests() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client1 = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request1, client_response1) = client1.encapsulate(REQUEST).unwrap();
        let client2 = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request2, client_response2) = client2.encapsulate(REQUEST).unwrap();
        assert_ne!(enc_request1, enc_request2);

        let (request1, server_response1) = server.decapsulate(&enc_request1).unwrap();
        assert_eq!(&request1[..], REQUEST);
        let (request2, server_response2) = server.decapsulate(&enc_request2).unwrap();
        assert_eq!(&request2[..], REQUEST);

        let enc_response1 = server_response1.encapsulate(RESPONSE).unwrap();
        let enc_response2 = server_response2.encapsulate(RESPONSE).unwrap();
        assert_ne!(enc_response1, enc_response2);

        let response1 = client_response1.decapsulate(&enc_response1).unwrap();
        assert_eq!(&response1[..], RESPONSE);
        let response2 = client_response2.decapsulate(&enc_response2).unwrap();
        assert_eq!(&response2[..], RESPONSE);
    }

    fn assert_truncated<T: Debug>(res: Res<T>) {
        match res.unwrap_err() {
            Error::Truncated => {}
            #[cfg(feature = "rust-hpke")]
            Error::Aead(_) => {}
            #[cfg(feature = "nss")]
            Error::Crypto(_) => {}
            Error::Io(e) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
            e => panic!("unexpected error type: {e:?}"),
        }
    }

    #[test]
    fn request_response_rejects_tampered_ciphertext() {
        init();
        let server = Server::new(make_config()).unwrap();
        let encoded = server.config().encode().unwrap();
        let client = ClientRequest::from_encoded_config(&encoded).unwrap();
        let (mut request, client_response) = client.encapsulate(REQUEST).unwrap();
        let (_, server_response) = server.decapsulate(&request).unwrap();
        *request.last_mut().unwrap() ^= 1;
        assert!(server.decapsulate(&request).is_err());

        let mut response = server_response.encapsulate(RESPONSE).unwrap();
        *response.last_mut().unwrap() ^= 1;
        assert!(client_response.decapsulate(&response).is_err());

        let client = ClientRequest::from_encoded_config(&encoded).unwrap();
        let (request, client_response) = client.encapsulate(REQUEST).unwrap();
        let (_, server_response) = server.decapsulate(&request).unwrap();
        let mut response = server_response.encapsulate(RESPONSE).unwrap();
        response[0] ^= 1; // The response nonce precedes the ciphertext.
        assert!(client_response.decapsulate(&response).is_err());
    }

    fn request_truncated(cut: usize) -> Res<(Vec<u8>, crate::ServerResponse)> {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();

        server.decapsulate(&enc_request[..cut])
    }

    #[test]
    fn request_truncated_header() {
        assert!(matches!(
            request_truncated(crate::REQUEST_HEADER_LEN),
            Err(Error::Truncated)
        ));
    }

    #[test]
    fn request_truncated_enc() {
        let cut = crate::REQUEST_HEADER_LEN + KEM.n_enc() - 1;
        assert!(matches!(request_truncated(cut), Err(Error::Truncated)));
    }

    #[test]
    fn request_truncated_ct() {
        let cut = crate::REQUEST_HEADER_LEN + KEM.n_enc() + SYMMETRIC[0].aead().n_t() - 1;
        assert_truncated(request_truncated(cut));
    }

    /// A request that uses a symmetric suite that is not in the server
    /// configuration is rejected.
    #[test]
    fn request_mismatched_suite() {
        init();

        let (server, client) = make_mismatched();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();

        let res = server.decapsulate(&enc_request);
        assert!(matches!(res, Err(Error::Unsupported)));
    }

    fn response_truncated(cut: usize) {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();

        assert!(matches!(
            client_response.decapsulate(&enc_response[..cut]),
            Err(Error::Truncated)
        ));
    }

    #[test]
    fn response_truncated_ct() {
        // nonce is 16, aead needs at least 16 more
        response_truncated(20);
    }

    #[test]
    fn response_truncated_nonce() {
        response_truncated(7);
    }

    #[cfg(feature = "rust-hpke")]
    #[test]
    fn derive_key_pair() {
        const IKM: &[u8] = &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        ];
        const EXPECTED_CONFIG: &[u8] = &[
            0x01, 0x00, 0x20, 0xfc, 0x01, 0x38, 0x93, 0x64, 0x10, 0x31, 0x1a, 0x0c, 0x64, 0x1a,
            0x5c, 0xa0, 0x86, 0x39, 0x1d, 0xe8, 0xe7, 0x03, 0x82, 0x33, 0x3f, 0x6d, 0x64, 0x49,
            0x25, 0x21, 0xad, 0x7d, 0xc7, 0x8a, 0x5d, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x03,
        ];

        init();

        let config = KeyConfig::decode(EXPECTED_CONFIG).unwrap();

        let new_config = KeyConfig::derive(KEY_ID, KEM, Vec::from(SYMMETRIC), IKM).unwrap();
        assert_eq!(config.key_id(), new_config.key_id());
        assert_eq!(config.kem(), new_config.kem());
        assert_eq!(config.symmetric(), new_config.symmetric());

        let server = Server::new(new_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        assert_eq!(EXPECTED_CONFIG, encoded_config);
    }

    #[test]
    fn request_from_config_list() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let mut header: [u8; 2] = [0; 2];
        header[0] = u8::try_from((encoded_config.len() & 0xFF00) >> 8).unwrap();
        header[1] = u8::try_from(encoded_config.len() & 0xFF).unwrap();
        let mut encoded_config_list = Vec::new();
        encoded_config_list.extend(header.to_vec());
        encoded_config_list.extend(encoded_config);

        let client = ClientRequest::from_encoded_config_list(&encoded_config_list).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();

        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(&response[..], RESPONSE);
    }

    /// Unsupported configurations in a list are skipped, but a bad list is an error.
    #[test]
    fn request_from_config_list_unsupported() {
        const UNSUPPORTED: &[u8] = &[0, 3, 0, 0, 0];

        init();

        let server = Server::new(make_config()).unwrap();
        let mut encoded_config_list = Vec::from(UNSUPPORTED);
        encoded_config_list.extend(KeyConfig::encode_list(&[server.config()]).unwrap());
        encoded_config_list.extend_from_slice(UNSUPPORTED);

        let client = ClientRequest::from_encoded_config_list(&encoded_config_list).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();
        let (request, _) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        encoded_config_list.push(0);
        let res = ClientRequest::from_encoded_config_list(&encoded_config_list);
        assert!(matches!(res, Err(Error::Io(_))));
    }

    fn selected_config(encoded: &[u8]) -> (KeyId, Kem) {
        let client = ClientRequest::from_encoded_config_list(encoded).unwrap();
        let (request, _) = client.encapsulate(REQUEST).unwrap();
        let [id, high, low] = request[..3].try_into().unwrap();
        (id, Kem::try_from(u16::from_be_bytes([high, low])).unwrap())
    }

    #[test]
    fn request_from_config_list_keeps_first_equal_kem() {
        init();
        let first = make_config();
        let mut second = first.clone();
        second.key_id += 1;
        for entries in [[&first, &second], [&second, &first]] {
            let encoded = KeyConfig::encode_list(&entries).unwrap();
            assert_eq!(selected_config(&encoded), (entries[0].key_id(), KEM));
        }
    }

    #[test]
    fn request_from_config_list_respects_kem_preference() {
        init();
        let configs = [
            (KEY_ID, Kem::XWing),
            (KEY_ID + 1, Kem::X25519Sha256),
            (KEY_ID + 2, Kem::P256Sha256),
            (KEY_ID + 3, Kem::P384Sha384),
            (KEY_ID + 4, Kem::P521Sha512),
        ]
        .into_iter()
        .filter(|&(_, kem)| HpkeConfig::new(kem, Kdf::HkdfSha256, Aead::Aes128Gcm).supported())
        .filter_map(
            |(id, kem)| match KeyConfig::new(id, kem, SYMMETRIC.to_vec()) {
                Ok(config) => Some(config),
                // A provider can support a KEM for sending without generating its keys.
                Err(Error::Unsupported) => None,
                Err(error) => panic!("failed to generate key for {kem:?}: {error}"),
            },
        )
        .collect::<Vec<_>>();

        for (preferred, other) in configs.iter().zip(configs.iter().skip(1)) {
            for entries in [[preferred, other], [other, preferred]] {
                let encoded = KeyConfig::encode_list(&entries).unwrap();
                assert_eq!(
                    selected_config(&encoded),
                    (preferred.key_id(), preferred.kem())
                );
            }
        }
    }

    #[test]
    fn request_from_config_list_skips_unsupported_suites() {
        init();
        let unusable = KeyConfig::new(KEY_ID + 1, KEM, SYMMETRIC.to_vec()).unwrap();
        let mut encoded = KeyConfig::encode_list(&[unusable]).unwrap();
        let suites_start = encoded.len() - SYMMETRIC.len() * size_of::<[u16; 2]>();
        encoded[suites_start..].fill(0);
        assert!(matches!(
            ClientRequest::from_encoded_config_list(&encoded),
            Err(Error::Unsupported)
        ));

        encoded.extend(KeyConfig::encode_list(&[make_config()]).unwrap());
        assert_eq!(selected_config(&encoded), (KEY_ID, KEM));
    }

    #[test]
    fn request_from_config_list_rejects_truncated_entries() {
        init();
        let valid = KeyConfig::encode_list(&[make_config()]).unwrap();
        let [high, low] = u16::from(Kem::XWing).to_be_bytes();
        for tail in [&[0, 1][..], &[0, 3, KEY_ID, high, low]] {
            let mut encoded = valid.clone();
            encoded.extend_from_slice(tail);
            assert!(matches!(
                ClientRequest::from_encoded_config_list(&encoded),
                Err(Error::Truncated)
            ));
        }
    }

    #[test]
    fn request_from_config_list_rejects_extra_bytes_in_entry() {
        init();
        let config = make_config();
        let mut encoded = KeyConfig::encode_list(&[&config]).unwrap();
        let mut extra = config.encode().unwrap();
        extra.push(0);
        encoded.extend_from_slice(&u16::try_from(extra.len()).unwrap().to_be_bytes());
        encoded.extend(extra);
        assert!(matches!(
            ClientRequest::from_encoded_config_list(&encoded),
            Err(Error::Format)
        ));
    }
}
