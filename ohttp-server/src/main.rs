#![deny(warnings, clippy::pedantic)]

use std::{
    io::Cursor,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use bhttp::{Message, Mode, StatusCode};
use futures_util::stream::StreamExt;
use ohttp::{
    KeyConfig, Server as OhttpServer, SymmetricSuite,
    hpke::{Aead, Kdf, Kem},
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use structopt::StructOpt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::TcpListenerStream;
use warp::Filter;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn load_tls_config(cert_path: &Path, key_path: &Path) -> Res<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?)
}

#[derive(Debug, StructOpt)]
#[structopt(name = "ohttp-server", about = "Serve oblivious HTTP requests.")]
struct Args {
    /// The address to bind to.
    #[structopt(default_value = "127.0.0.1:9443")]
    address: SocketAddr,

    /// When creating message/bhttp, use the indeterminate-length form.
    #[structopt(long, short = "n", alias = "indefinite")]
    indeterminate: bool,

    /// Advertise classical X25519 only.
    #[structopt(long)]
    x25519: bool,

    /// Advertise X-Wing and a classical X25519 fallback (requires rust-hpke).
    #[structopt(long, conflicts_with = "x25519")]
    x25519_fallback: bool,

    /// Certificate to use for serving.
    #[structopt(long, short = "c", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.crt"))]
    certificate: PathBuf,

    /// Key for the certificate to use for serving.
    #[structopt(long, short = "k", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.key"))]
    key: PathBuf,
}

impl Args {
    fn servers(&self) -> Res<Vec<OhttpServer>> {
        if self.x25519_fallback && cfg!(feature = "nss") {
            return Err("--x25519-fallback requires rust-hpke".into());
        }
        let primary = if self.x25519 || cfg!(feature = "nss") {
            Kem::X25519Sha256
        } else {
            Kem::XWing
        };
        std::iter::once(primary)
            .chain(self.x25519_fallback.then_some(Kem::X25519Sha256))
            .zip(0..)
            .map(|(kem, key_id)| new_server(key_id, kem).map_err(Into::into))
            .collect()
    }

    fn mode(&self) -> Mode {
        if self.indeterminate {
            Mode::IndeterminateLength
        } else {
            Mode::KnownLength
        }
    }
}

fn new_server(key_id: u8, kem: Kem) -> Result<OhttpServer, ohttp::Error> {
    let aeads = if kem == Kem::XWing {
        [Aead::ChaCha20Poly1305, Aead::Aes128Gcm]
    } else {
        [Aead::Aes128Gcm, Aead::ChaCha20Poly1305]
    };
    let symmetric = aeads
        .into_iter()
        .map(|aead| SymmetricSuite::new(Kdf::HkdfSha256, aead))
        .collect();
    OhttpServer::new(KeyConfig::new(key_id, kem, symmetric)?)
}

fn key_config_list(servers: &[OhttpServer]) -> Result<Vec<u8>, ohttp::Error> {
    let configs = servers.iter().map(OhttpServer::config).collect::<Vec<_>>();
    KeyConfig::encode_list(&configs)
}

fn generate_reply(servers: &[OhttpServer], enc_request: &[u8], mode: Mode) -> Res<Vec<u8>> {
    let key_id = *enc_request.first().ok_or(ohttp::Error::Truncated)?;
    // Gateway key IDs match their positions in the server list.
    let ohttp = servers
        .get(usize::from(key_id))
        .ok_or(ohttp::Error::KeyId)?;
    let (request, server_response) = ohttp.decapsulate(enc_request)?;
    let bin_request = Message::read_bhttp(&mut Cursor::new(&request[..]))?;

    let mut bin_response = Message::response(StatusCode::OK);
    bin_response.write_content(b"Received:\r\n---8<---\r\n");
    let mut tmp = Vec::new();
    bin_request.write_http(&mut tmp)?;
    bin_response.write_content(&tmp);
    bin_response.write_content(b"--->8---\r\n");

    let mut response = Vec::new();
    bin_response.write_bhttp(mode, &mut response)?;
    let enc_response = server_response.encapsulate(&response)?;
    Ok(enc_response)
}

#[allow(clippy::unused_async)]
async fn serve(
    body: warp::hyper::body::Bytes,
    servers: Arc<Mutex<Vec<OhttpServer>>>,
    mode: Mode,
) -> Result<impl warp::Reply, std::convert::Infallible> {
    match generate_reply(&servers.lock().unwrap(), &body[..], mode) {
        Ok(resp) => Ok(warp::http::Response::builder()
            .header("Content-Type", "message/ohttp-res")
            .body(resp)),
        Err(e) => {
            if let Ok(oe) = e.downcast::<::ohttp::Error>() {
                Ok(warp::http::Response::builder()
                    .status(422)
                    .body(Vec::from(format!("Error: {oe:?}").as_bytes())))
            } else {
                Ok(warp::http::Response::builder()
                    .status(400)
                    .body(Vec::from(&b"Request error"[..])))
            }
        }
    }
}

fn gateway_filter(
    servers: Vec<OhttpServer>,
    mode: Mode,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    let servers = Arc::new(Mutex::new(servers));
    warp::post()
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(warp::any().map(move || Arc::clone(&servers)))
        .and(warp::any().map(move || mode))
        .and_then(serve)
}

#[tokio::main]
async fn main() -> Res<()> {
    let args = Args::from_args();
    ::ohttp::init();
    env_logger::try_init().unwrap();

    let servers = args.servers()?;
    println!("Config: {}", hex::encode(key_config_list(&servers)?));
    let filter = gateway_filter(servers, args.mode());

    let tls_config = Arc::new(load_tls_config(&args.certificate, &args.key)?);
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(args.address).await?;
    let incoming = TcpListenerStream::new(listener).filter_map(move |conn| {
        let acceptor = acceptor.clone();
        async move {
            match conn {
                Ok(stream) => match acceptor.accept(stream).await {
                    Ok(tls) => Some(Ok(tls)),
                    Err(e) => {
                        eprintln!("TLS handshake failed: {e}");
                        None
                    }
                },
                Err(e) => Some(Err(e)),
            }
        }
    });

    warp::serve(filter).serve_incoming(incoming).await;

    Ok(())
}

#[cfg(all(test, feature = "rust-hpke"))]
mod tests {
    use ohttp::ClientRequest;

    use super::{Args, Cursor, Kem, KeyConfig, Message, Mode, StatusCode, StructOpt};

    #[test]
    fn key_config_defaults_to_xwing_with_x25519_opt_in() {
        let default = Args::from_iter_safe(["ohttp-server"]).unwrap();
        let compatible = Args::from_iter_safe(["ohttp-server", "--x25519"]).unwrap();

        for (args, kem) in [(default, Kem::XWing), (compatible, Kem::X25519Sha256)] {
            let list = super::key_config_list(&args.servers().unwrap()).unwrap();
            let configs = KeyConfig::decode_list(&list).unwrap();
            assert_eq!(configs.len(), 1);
            assert_eq!(
                configs[0].encode().unwrap()[1..3],
                u16::from(kem).to_be_bytes()
            );
        }
    }

    #[tokio::test]
    async fn dual_gateway_serves_both_client_types() {
        let args = Args::from_iter_safe(["ohttp-server", "--x25519-fallback"]).unwrap();
        let servers = args.servers().unwrap();
        let list = super::key_config_list(&servers).unwrap();
        let mut configs = KeyConfig::decode_list(&list).unwrap();
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].encode().unwrap()[..3], [0, 0x64, 0x7a]);
        let modern = ClientRequest::from_encoded_config_list(&list).unwrap();
        let classical = ClientRequest::from_config(&mut configs[1]).unwrap();
        let gateway = super::gateway_filter(servers, args.mode());

        let mut malformed = list;
        // Make the first ML-KEM public key coefficient noncanonical.
        malformed[5..7].fill(0xff);
        assert!(ClientRequest::from_encoded_config_list(&malformed).is_err());

        let mut wire = Vec::new();
        Message::read_http(&mut Cursor::new(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ))
        .unwrap()
        .write_bhttp(Mode::KnownLength, &mut wire)
        .unwrap();

        for (client, header) in [(modern, [0, 0x64, 0x7a]), (classical, [1, 0, 0x20])] {
            let (request, response) = client.encapsulate(&wire).unwrap();
            assert_eq!(request[..3], header);
            let reply = warp::test::request()
                .method("POST")
                .body(request)
                .reply(&gateway)
                .await;
            assert_eq!(reply.status(), 200);
            let clear = response.decapsulate(reply.body()).unwrap();
            assert_eq!(
                Message::read_bhttp(&mut Cursor::new(clear))
                    .unwrap()
                    .control()
                    .status(),
                Some(StatusCode::OK)
            );
        }

        let reply = warp::test::request()
            .method("POST")
            .body(vec![u8::MAX])
            .reply(&gateway)
            .await;
        assert_eq!(reply.status(), 422);
        assert_eq!(reply.body().as_ref(), b"Error: KeyId");
    }

    #[test]
    fn classical_only_and_dual_flags_conflict() {
        assert!(Args::from_iter_safe(["ohttp-server", "--x25519", "--x25519-fallback"]).is_err());
    }
}
