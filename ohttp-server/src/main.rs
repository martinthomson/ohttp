#![deny(warnings, clippy::pedantic)]

use std::{
    io::Cursor,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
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
use warp::{
    Filter,
    http::{HeaderValue, StatusCode as HttpStatus, header::CONTENT_TYPE},
    reply::Response,
};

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

fn parse_kem(value: &str) -> Result<Kem, String> {
    match value {
        "x25519" => Ok(Kem::X25519Sha256),
        "xwing" => Ok(Kem::XWing),
        "p256" => Ok(Kem::P256Sha256),
        "p384" => Ok(Kem::P384Sha384),
        "p521" => Ok(Kem::P521Sha512),
        _ => Err(format!(
            "unknown KEM {value:?}, expected x25519, xwing, p256, p384, or p521"
        )),
    }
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

    /// Advertise a key for each supported option, in argument order.
    #[structopt(long = "kem", number_of_values = 1, parse(try_from_str = parse_kem), default_value = "x25519")]
    kems: Vec<Kem>,

    /// Certificate to use for serving.
    #[structopt(long, short = "c", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.crt"))]
    certificate: PathBuf,

    /// Key for the certificate to use for serving.
    #[structopt(long, short = "k", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/server.key"))]
    key: PathBuf,
}

impl Args {
    fn servers(&self) -> Res<Vec<OhttpServer>> {
        let max_keys = usize::from(u8::MAX) + 1;
        if self.kems.len() > max_keys {
            return Err(format!("at most {max_keys} --kem options are allowed").into());
        }
        let mut servers = Vec::new();
        for &kem in &self.kems {
            let key_id = u8::try_from(servers.len())?;
            match new_server(key_id, kem) {
                Ok(server) => servers.push(server),
                Err(ohttp::Error::Unsupported) => {
                    eprintln!("Warning: skipping unsupported KEM {kem:?}");
                }
                Err(error) => return Err(error.into()),
            }
        }
        if servers.is_empty() {
            return Err("no supported KEMs requested".into());
        }
        Ok(servers)
    }

    fn mode(&self) -> Mode {
        if self.indeterminate {
            Mode::IndeterminateLength
        } else {
            Mode::KnownLength
        }
    }
}

fn generate_reply(servers: &[OhttpServer], enc_request: &[u8], mode: Mode) -> Res<Vec<u8>> {
    let id = usize::from(*enc_request.first().ok_or(ohttp::Error::Truncated)?);
    let (request, server_response) = servers
        .get(id)
        .ok_or(ohttp::Error::KeyId)?
        .decapsulate(enc_request)?;
    Ok(server_response.encapsulate(&write_target_reply(request, mode)?)?)
}

fn write_target_reply(request: Vec<u8>, mode: Mode) -> Result<Vec<u8>, bhttp::Error> {
    let mut reader = Cursor::new(request);
    let bin_request = Message::read_bhttp(&mut reader)?;
    if !bin_request.control().is_request() {
        return Err(bhttp::Error::ExpectedRequest);
    }

    // Trailing BHTTP padding does not appear in the HTTP echo.
    let capacity = usize::try_from(reader.position()).unwrap() + 128;
    let mut content = reader.into_inner();
    content.clear();
    if content.capacity() < capacity {
        drop(content);
        content = Vec::with_capacity(capacity);
    }
    content.extend_from_slice(b"Received:\r\n---8<---\r\n");
    bin_request.write_http(&mut content)?;
    content.extend_from_slice(b"--->8---\r\n");
    drop(bin_request);

    let mut response = Message::response(StatusCode::OK);
    // This response needs at most 14 bytes of BHTTP framing.
    // OHTTP sealing uses a separate buffer.
    let mut wire = Vec::with_capacity(content.len() + 16);
    response.set_content(content);
    response.write_bhttp(mode, &mut wire)?;
    Ok(wire)
}

fn serve(body: &[u8], servers: &[OhttpServer], mode: Mode) -> Response {
    match generate_reply(servers, body, mode) {
        Ok(resp) => {
            let mut reply = Response::new(resp.into());
            reply
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("message/ohttp-res"));
            reply
        }
        Err(error) => {
            let (status, body) = match error.downcast::<ohttp::Error>() {
                Ok(error) => (
                    HttpStatus::UNPROCESSABLE_ENTITY,
                    format!("Error: {error:?}").into(),
                ),
                Err(_) => (HttpStatus::BAD_REQUEST, "Request error".into()),
            };
            let mut reply = Response::new(body);
            *reply.status_mut() = status;
            reply
        }
    }
}

fn new_server(key_id: u8, kem: Kem) -> Result<OhttpServer, ohttp::Error> {
    let config = KeyConfig::new(
        key_id,
        kem,
        vec![
            SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
        ],
    )?;
    OhttpServer::new(config)
}

fn gateway_filter(
    ohttp: Vec<OhttpServer>,
    mode: Mode,
) -> impl Filter<Extract = (Response,), Error = warp::Rejection> + Clone {
    let servers = Arc::new(ohttp);
    warp::post()
        .and(warp::path::end())
        .and(warp::body::bytes())
        .map(move |body: warp::hyper::body::Bytes| serve(&body, &servers, mode))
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

    let servers = args.servers()?;
    let configs = servers.iter().map(OhttpServer::config).collect::<Vec<_>>();
    println!("Config: {}", hex::encode(KeyConfig::encode_list(&configs)?));
    let filter = gateway_filter(servers, args.mode());
    let incoming = tls_connections(&args).await?;
    warp::serve(filter).serve_incoming(incoming).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use ohttp::ClientRequest;

    use super::{
        Args, Cursor, HttpStatus, Kem, KeyConfig, Message, Mode, OhttpServer, StatusCode,
        StructOpt, gateway_filter, new_server,
    };

    #[test]
    fn kem_options() {
        ohttp::init();
        let default = Args::from_iter_safe(["ohttp-server"]).unwrap();
        assert_eq!(default.kems, [Kem::X25519Sha256]);
        assert!(matches!(default.mode(), Mode::KnownLength));
        let indeterminate = Args::from_iter_safe(["ohttp-server", "--indeterminate"]).unwrap();
        assert!(matches!(indeterminate.mode(), Mode::IndeterminateLength));
        let unknown = Args::from_iter_safe(["ohttp-server", "--kem=unknown"]);
        assert!(unknown.is_err());
    }

    #[test]
    fn too_many_kem_options() {
        let flags = std::iter::once("ohttp-server").chain(std::iter::repeat_n(
            "--kem=x25519",
            usize::from(u8::MAX) + 2,
        ));
        let args = Args::from_iter_safe(flags).unwrap();
        assert!(args.servers().is_err());
    }

    #[tokio::test]
    async fn gateway_routes_each_advertised_key() {
        const X_WING: (&str, Kem) = ("--kem=xwing", Kem::XWing);
        const X25519: (&str, Kem) = ("--kem=x25519", Kem::X25519Sha256);
        const OPTIONS: [(&str, Kem); 5] = [
            X_WING,
            X25519,
            ("--kem=p256", Kem::P256Sha256),
            ("--kem=p384", Kem::P384Sha384),
            ("--kem=p521", Kem::P521Sha512),
        ];

        ohttp::init();
        let supported: Vec<_> = OPTIONS
            .into_iter()
            .filter_map(|(_, kem)| match new_server(0, kem) {
                Ok(_) => Some(kem),
                Err(ohttp::Error::Unsupported) => None,
                Err(error) => panic!("failed to create a key for {kem:?}: {error}"),
            })
            .collect();
        let orders: &[&[(&str, Kem)]] = &[
            &[X_WING],
            &[X25519],
            &[X_WING, X25519],
            &[X25519, X_WING],
            &[X25519, X25519],
            &OPTIONS,
        ];

        let message = Message::read_http(&mut Cursor::new(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\ntest",
        ))
        .unwrap();
        let mut wire = Vec::new();
        message.write_bhttp(Mode::KnownLength, &mut wire).unwrap();

        for &order in orders {
            let flags = std::iter::once("ohttp-server").chain(order.iter().map(|&(flag, _)| flag));
            let args = Args::from_iter_safe(flags).unwrap();
            let expected_kems: Vec<_> = order
                .iter()
                .map(|&(_, kem)| kem)
                .filter(|kem| supported.contains(kem))
                .collect();
            let servers = args.servers();
            if expected_kems.is_empty() {
                assert!(servers.is_err());
                continue;
            }
            let servers = servers.unwrap();
            let list = KeyConfig::encode_list(
                &servers.iter().map(OhttpServer::config).collect::<Vec<_>>(),
            )
            .unwrap();
            let configs = KeyConfig::decode_list(&list).unwrap();
            assert_eq!(configs.len(), expected_kems.len());
            let server = gateway_filter(servers, Mode::IndeterminateLength);

            for (index, (config, kem)) in configs.iter().zip(expected_kems).enumerate() {
                let client = ClientRequest::from_encoded_config(&config.encode().unwrap()).unwrap();
                let (request, response) = client.encapsulate(&wire).unwrap();
                assert_eq!(request[0], u8::try_from(index).unwrap());
                assert_eq!(request[1..3], u16::from(kem).to_be_bytes());
                let reply = warp::test::request()
                    .method("POST")
                    .body(request)
                    .reply(&server)
                    .await;
                assert_eq!(reply.status(), HttpStatus::OK);
                assert_eq!(reply.headers()["content-type"], "message/ohttp-res");
                let clear = response.decapsulate(reply.body()).unwrap();
                assert_echo_reply(clear, Mode::IndeterminateLength, &message);
            }
        }
    }

    fn assert_echo_reply(wire: Vec<u8>, mode: Mode, request: &Message) {
        let mut expected = b"Received:\r\n---8<---\r\n".to_vec();
        request.write_http(&mut expected).unwrap();
        expected.extend_from_slice(b"--->8---\r\n");

        assert_eq!(Mode::try_from(u64::from(wire[0])).unwrap(), mode);
        let reply = Message::read_bhttp(&mut Cursor::new(wire)).unwrap();
        assert_eq!(reply.control().status(), Some(StatusCode::OK));
        assert_eq!(reply.content(), expected);
    }

    #[test]
    fn concurrent_replies_share_one_key() {
        ohttp::init();
        let servers = &[new_server(0, Kem::X25519Sha256).unwrap()];
        let config = servers[0].config().encode().unwrap();
        let mode = Mode::KnownLength;
        let start = &std::sync::Barrier::new(2);
        let [first, second] = ["one", "two"].map(|path| {
            let http = format!("GET /{path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let message = Message::read_http(&mut Cursor::new(http)).unwrap();
            let mut wire = Vec::new();
            message.write_bhttp(mode, &mut wire).unwrap();
            let client = ClientRequest::from_encoded_config(&config).unwrap();
            let (request, response) = client.encapsulate(&wire).unwrap();
            move || {
                start.wait();
                let reply = super::generate_reply(servers, &request, mode).unwrap();
                let clear = response.decapsulate(&reply).unwrap();
                assert_echo_reply(clear, mode, &message);
            }
        });
        std::thread::scope(|scope| {
            scope.spawn(first);
            second();
        });
    }

    #[tokio::test]
    async fn gateway_rejects_bad_requests() {
        ohttp::init();
        let server = new_server(0, Kem::X25519Sha256).unwrap();
        let config = server.config().encode().unwrap();
        let encapsulate = |body: &[u8]| {
            let client = ClientRequest::from_encoded_config(&config).unwrap();
            client.encapsulate(body).unwrap().0
        };
        let no_host = Message::request(b"GET".into(), b"https".into(), vec![], b"/".into());
        let mut wire = Vec::new();
        no_host.write_bhttp(Mode::KnownLength, &mut wire).unwrap();
        let filter = gateway_filter(vec![server], Mode::KnownLength);

        for (request, status) in [
            (vec![], HttpStatus::UNPROCESSABLE_ENTITY),
            (vec![1], HttpStatus::UNPROCESSABLE_ENTITY),
            (vec![0], HttpStatus::UNPROCESSABLE_ENTITY),
            (encapsulate(b"invalid"), HttpStatus::BAD_REQUEST),
            (encapsulate(&wire), HttpStatus::BAD_REQUEST),
        ] {
            let reply = warp::test::request()
                .method("POST")
                .body(request)
                .reply(&filter)
                .await;
            assert_eq!(reply.status(), status);
            let body = reply.body().as_ref();
            if status == HttpStatus::BAD_REQUEST {
                assert_eq!(body, b"Request error");
            } else {
                assert!(body.starts_with(b"Error: "));
            }
        }
    }

    #[test]
    fn reply_preserves_echo_in_both_modes() {
        for (size, trailers, padding) in [
            (0, false, 0),
            (0, true, 256),
            (16 * 1024, true, 0),
            (16 * 1024, false, 256),
        ] {
            let mut request =
                Message::request(b"POST".into(), b"https".into(), vec![], b"/".into());
            request.put_header(b"host", b"example.com");
            request.write_content(vec![b'x'; size]);
            if trailers {
                request.put_trailer(b"checksum", b"test");
            }
            let modes = [Mode::KnownLength, Mode::IndeterminateLength];
            for input in modes {
                let mut wire = Vec::new();
                request.write_bhttp(input, &mut wire).unwrap();
                wire.resize(wire.len() + padding, 0);
                for output in modes {
                    let reply = super::write_target_reply(wire.clone(), output).unwrap();
                    assert_echo_reply(reply, output, &request);
                }
            }
        }
    }

    #[test]
    fn rejects_response_as_request() {
        let mut wire = Vec::new();
        super::Message::response(super::StatusCode::OK)
            .write_bhttp(super::Mode::KnownLength, &mut wire)
            .unwrap();
        assert!(matches!(
            super::write_target_reply(wire, super::Mode::KnownLength),
            Err(bhttp::Error::ExpectedRequest)
        ));
    }
}
