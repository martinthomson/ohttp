#![deny(warnings, clippy::pedantic)]

use std::{
    io::Cursor,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use bhttp::{Message, Mode, StatusCode};
use futures_util::stream::{Stream, StreamExt};
use ohttp::{
    KeyConfig, Server as OhttpServer, SymmetricSuite,
    hpke::{Aead, Kdf, Kem},
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use structopt::StructOpt;
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::wrappers::TcpListenerStream;
use warp::Filter;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn load_tls_config(cert_path: &Path, key_path: &Path) -> Res<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    Ok(tls_config_builder()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?)
}

fn tls_config_builder()
-> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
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

    /// Certificate to use for serving.
    #[structopt(long, short = "c", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.crt"))]
    certificate: PathBuf,

    /// Key for the certificate to use for serving.
    #[structopt(long, short = "k", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.key"))]
    key: PathBuf,
}

impl Args {
    fn mode(&self) -> Mode {
        if self.indeterminate {
            Mode::IndeterminateLength
        } else {
            Mode::KnownLength
        }
    }
}

fn generate_reply(
    ohttp_ref: &Arc<Mutex<OhttpServer>>,
    enc_request: &[u8],
    mode: Mode,
) -> Res<Vec<u8>> {
    let ohttp = ohttp_ref.lock().unwrap();
    let (request, server_response) = ohttp.decapsulate(enc_request)?;
    Ok(server_response.encapsulate(&write_target_reply(&request, mode)?)?)
}

fn write_target_reply(request: &[u8], mode: Mode) -> Result<Vec<u8>, bhttp::Error> {
    let bin_request = Message::read_bhttp(&mut Cursor::new(request))?;

    let mut bin_response = Message::response(StatusCode::OK);
    bin_response.write_content(b"Received:\r\n---8<---\r\n");
    let mut tmp = Vec::new();
    bin_request.write_http(&mut tmp)?;
    bin_response.write_content(&tmp);
    bin_response.write_content(b"--->8---\r\n");

    let mut response = Vec::new();
    bin_response.write_bhttp(mode, &mut response)?;
    Ok(response)
}

#[allow(clippy::unused_async)]
async fn serve(
    body: warp::hyper::body::Bytes,
    ohttp: Arc<Mutex<OhttpServer>>,
    mode: Mode,
) -> Result<impl warp::Reply, std::convert::Infallible> {
    match generate_reply(&ohttp, &body[..], mode) {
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

fn with_ohttp(
    ohttp: Arc<Mutex<OhttpServer>>,
) -> impl Filter<Extract = (Arc<Mutex<OhttpServer>>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || Arc::clone(&ohttp))
}

fn new_server() -> Res<OhttpServer> {
    let config = KeyConfig::new(
        0,
        Kem::X25519Sha256,
        vec![
            SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
        ],
    )?;
    Ok(OhttpServer::new(config)?)
}

fn gateway_filter(
    ohttp: OhttpServer,
    mode: Mode,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::post()
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(with_ohttp(Arc::new(Mutex::new(ohttp))))
        .and(warp::any().map(move || mode))
        .and_then(serve)
}

async fn tls_connections(
    args: &Args,
) -> Res<impl Stream<Item = std::io::Result<TlsStream<tokio::net::TcpStream>>>> {
    let tls_config = Arc::new(load_tls_config(&args.certificate, &args.key)?);
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(args.address).await?;
    Ok(TcpListenerStream::new(listener).filter_map(move |conn| {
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
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    tokio::task::yield_now().await;
                    None
                }
                Err(error) => Some(Err(error)),
            }
        }
    }))
}

#[tokio::main]
async fn main() -> Res<()> {
    let args = Args::from_args();
    ::ohttp::init();
    env_logger::try_init().unwrap();

    let ohttp = new_server()?;
    println!(
        "Config: {}",
        hex::encode(KeyConfig::encode_list(&[ohttp.config()])?)
    );
    let filter = gateway_filter(ohttp, args.mode());
    let incoming = tls_connections(&args).await?;
    warp::serve(filter).serve_incoming(incoming).await;

    Ok(())
}
