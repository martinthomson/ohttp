#![deny(warnings, clippy::pedantic)]

use std::{
    future::poll_fn,
    io::{self, Cursor},
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use bhttp::{Message, Mode, StatusCode};
use futures_util::stream::{self, Stream, StreamExt};
use ohttp::{
    KeyConfig, Server as OhttpServer, SymmetricSuite,
    hpke::{Aead, Kdf, Kem},
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use structopt::StructOpt;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    task::{JoinSet, yield_now},
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::wrappers::TcpListenerStream;
use warp::Filter;

const MAX_PENDING_HANDSHAKES: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type Res<T> = Result<T, Box<dyn std::error::Error>>;
type GatewayKeys = Mutex<Vec<OhttpServer>>;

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

fn generate_reply(servers: &GatewayKeys, enc_request: &[u8], mode: Mode) -> Res<Vec<u8>> {
    let id = usize::from(*enc_request.first().ok_or(ohttp::Error::Truncated)?);
    let servers = servers.lock().unwrap();
    let (request, server_response) = servers
        .get(id)
        .ok_or(ohttp::Error::KeyId)?
        .decapsulate(enc_request)?;
    Ok(server_response.encapsulate(&write_target_reply(&request, mode)?)?)
}

fn write_target_reply(request: &[u8], mode: Mode) -> Result<Vec<u8>, bhttp::Error> {
    let bin_request = Message::read_bhttp(&mut Cursor::new(request))?;
    if !bin_request.control().is_request() {
        return Err(bhttp::Error::ExpectedRequest);
    }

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
    ohttp: Arc<GatewayKeys>,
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
    ohttp: Arc<GatewayKeys>,
) -> impl Filter<Extract = (Arc<GatewayKeys>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || Arc::clone(&ohttp))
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
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    let ohttp = Mutex::new(ohttp);
    warp::post()
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(with_ohttp(Arc::new(ohttp)))
        .and(warp::any().map(move || mode))
        .and_then(serve)
}

async fn tls_connections(
    args: &Args,
) -> Res<impl Stream<Item = std::io::Result<TlsStream<tokio::net::TcpStream>>>> {
    let tls_config = Arc::new(load_tls_config(&args.certificate, &args.key)?);
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(args.address).await?;
    Ok(negotiate_tls(
        TcpListenerStream::new(listener),
        acceptor,
        TLS_HANDSHAKE_TIMEOUT,
    ))
}

fn negotiate_tls<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    connections: impl Stream<Item = io::Result<I>>,
    acceptor: TlsAcceptor,
    deadline: Duration,
) -> impl Stream<Item = io::Result<TlsStream<I>>> {
    let inline: Option<Pin<Box<_>>> = None;
    let state = (
        Some(Box::pin(connections)),
        acceptor,
        inline,
        JoinSet::new(),
        None,
    );
    stream::unfold(
        state,
        move |(mut incoming, acceptor, mut inline, mut pending, mut accept_error)| async move {
            let item = loop {
                let accepting = incoming.is_some()
                    && pending.len() + usize::from(inline.is_some()) < MAX_PENDING_HANDSHAKES;
                let result = tokio::select! {
                    biased;
                    result = async { inline.as_mut().expect("handshake in progress").await }, if inline.is_some() => {
                        inline = None;
                        result
                    }
                    Some(result) = pending.join_next(), if !pending.is_empty() => {
                        match result {
                            Ok(result) => result,
                            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                            Err(error) => {
                                log::debug!("TLS handshake cancelled: {error}");
                                continue;
                            }
                        }
                    }
                    connection = async { incoming.as_mut()?.next().await }, if accepting => {
                        match connection {
                            Some(Ok(stream)) => {
                                let expires = Instant::now() + deadline;
                                let mut accept = acceptor.accept(stream);
                                // The timeout can poll TLS first even when its timer is ready.
                                let handshake = timeout_at(expires, poll_fn(move |cx| {
                                    if Instant::now() >= expires {
                                        return Poll::Ready(None);
                                    }
                                    std::pin::Pin::new(&mut accept).poll(cx).map(|result| {
                                        (Instant::now() < expires).then_some(result)
                                    })
                                }));
                                // Avoid spawning a task for the handshake the accept loop can poll itself.
                                if inline.is_none() {
                                    inline = Some(Box::pin(handshake));
                                } else {
                                    pending.spawn(handshake);
                                }
                            }
                            Some(Err(error)) if matches!(
                                error.kind(),
                                io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::Interrupted
                            ) => yield_now().await,
                            Some(Err(error)) => {
                                // Hyper stops serving on an accept error. Drain accepted sockets first.
                                incoming = None;
                                accept_error = Some(error);
                            }
                            None => incoming = None,
                        }
                        continue;
                    }
                    else => break Err(accept_error.take()?),
                };
                match result {
                    Ok(Some(Ok(stream))) => break Ok(stream),
                    Ok(Some(Err(error))) => log::debug!("TLS handshake failed: {error}"),
                    Ok(None) | Err(_) => log::debug!("TLS handshake timed out"),
                }
            };
            Some((item, (incoming, acceptor, inline, pending, accept_error)))
        },
    )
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
    use std::{cell::Cell, io, sync::Arc, time::Duration};

    use futures_util::{StreamExt, pin_mut, stream};
    use ohttp::ClientRequest;
    use rustls::server::ResolvesServerCertUsingSni;
    use tokio::{
        io::{AsyncReadExt, duplex},
        sync::{Notify, oneshot},
        time::timeout,
    };
    use tokio_rustls::TlsAcceptor;

    use super::{
        Args, Cursor, Kem, KeyConfig, MAX_PENDING_HANDSHAKES, Message, Mode, OhttpServer,
        StatusCode, StructOpt, gateway_filter, negotiate_tls, new_server, tls_config_builder,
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
        let mut expected = Vec::from(&b"Received:\r\n---8<---\r\n"[..]);
        message.write_http(&mut expected).unwrap();
        expected.extend_from_slice(b"--->8---\r\n");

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
            let server = gateway_filter(servers, Mode::KnownLength);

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
                assert_eq!(reply.status(), 200);
                assert_eq!(reply.headers()["content-type"], "message/ohttp-res");
                let clear = response.decapsulate(reply.body()).unwrap();
                let response = Message::read_bhttp(&mut Cursor::new(clear)).unwrap();
                assert_eq!(response.control().status(), Some(StatusCode::OK));
                assert_eq!(response.content(), expected);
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
            super::write_target_reply(&wire, super::Mode::KnownLength),
            Err(bhttp::Error::ExpectedRequest)
        ));
    }

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn test_acceptor() -> TlsAcceptor {
        let config = tls_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new()));
        TlsAcceptor::from(Arc::new(config))
    }

    fn tls_test_endpoints() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
        use std::sync::Arc;

        use rustls::{
            ClientConfig, RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        };
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        use super::tls_config_builder;

        // These credentials are public fixtures for the in-memory handshake.
        let pem = include_bytes!("../testdata/localhost-test.pem");
        let cert = CertificateDer::from_pem_slice(pem).unwrap();
        let key = PrivateKeyDer::from_pem_slice(pem).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(
            tls_config_builder()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        ));
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        ));
        (acceptor, connector)
    }

    #[tokio::test]
    async fn handshake_completes_while_earlier_peer_stalls() {
        use std::time::Duration;

        use futures_util::{StreamExt, pin_mut, stream};
        use rustls::pki_types::ServerName;
        use tokio::{io::duplex, time::timeout};

        use super::negotiate_tls;

        let (acceptor, connector) = tls_test_endpoints();
        let (stalled, _stalled_peer) = duplex(64);
        let (ready, peer) = duplex(16 * 1024);
        let incoming = negotiate_tls(
            stream::iter([Ok(stalled), Ok(ready)]).chain(stream::pending()),
            acceptor,
            Duration::from_secs(60),
        );
        pin_mut!(incoming);
        let connect = connector.connect(ServerName::try_from("localhost").unwrap(), peer);
        let (server, client) = timeout(Duration::from_secs(5), async {
            tokio::join!(incoming.next(), connect)
        })
        .await
        .unwrap();
        assert!(server.unwrap().is_ok());
        assert!(client.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_handshake_queue_drains_and_accepts_another() {
        use std::time::Duration;

        use futures_util::{StreamExt, TryStreamExt, future::try_join_all, stream};
        use rustls::pki_types::ServerName;
        use tokio::{io::duplex, sync::Notify, time::timeout};

        use super::{MAX_PENDING_HANDSHAKES, negotiate_tls};

        let (acceptor, connector) = tls_test_endpoints();
        let client_count = MAX_PENDING_HANDSHAKES + 1;
        let (sockets, peers): (Vec<_>, Vec<_>) =
            (0..client_count).map(|_| duplex(16 * 1024)).unzip();
        let queue_full = Notify::new();
        let sockets = stream::iter(sockets).enumerate().map(|(index, socket)| {
            if index + 1 == MAX_PENDING_HANDSHAKES {
                queue_full.notify_one();
            }
            Ok(socket)
        });
        let server = negotiate_tls(sockets, acceptor, Duration::from_secs(60));
        let clients = async {
            queue_full.notified().await;
            let name = ServerName::try_from("localhost").unwrap();
            try_join_all(
                peers
                    .into_iter()
                    .map(|peer| connector.connect(name.clone(), peer)),
            )
            .await
        };
        let (accepted, _) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(server.try_collect::<Vec<_>>(), clients)
        })
        .await
        .expect("the full TLS queue should drain")
        .unwrap();
        assert_eq!(accepted.len(), client_count);
    }

    #[tokio::test(start_paused = true)]
    async fn worker_handshake_expires_without_polling_the_listener() {
        use std::time::Duration;

        use futures_util::{StreamExt, pin_mut, stream};
        use tokio::{
            io::{AsyncReadExt, duplex},
            sync::oneshot,
            time::{advance, timeout},
        };

        use super::{TLS_HANDSHAKE_TIMEOUT, negotiate_tls};

        let (inline, mut inline_peer) = duplex(64);
        let (worker, mut worker_peer) = duplex(64);
        let (report_waiting, listener_waiting) = oneshot::channel();
        let (close_listener, closed) = oneshot::channel();
        let sockets = stream::iter([Ok(inline), Ok(worker)]).chain(
            stream::once(async {
                report_waiting.send(()).unwrap();
                closed.await.unwrap();
            })
            .filter_map(|()| async { None }),
        );
        let incoming = negotiate_tls(sockets, test_acceptor(), TLS_HANDSHAKE_TIMEOUT);
        pin_mut!(incoming);
        let watchdog = Duration::from_secs(5);
        tokio::select! {
            biased;
            _ = incoming.next() => panic!("listener ended while handshakes were pending"),
            seen = timeout(watchdog, listener_waiting) => seen.unwrap().unwrap(),
        }

        advance(TLS_HANDSHAKE_TIMEOUT).await;
        assert_eq!(
            timeout(watchdog, worker_peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        close_listener.send(()).unwrap();
        assert!(timeout(watchdog, incoming.next()).await.unwrap().is_none());
        assert_eq!(inline_peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_handshakes_are_bounded_and_cancelled() {
        let (sockets, mut peers): (Vec<_>, Vec<_>) =
            (0..=MAX_PENDING_HANDSHAKES).map(|_| duplex(64)).unzip();
        let accepted = Cell::new(0);
        let capacity_changed = Notify::new();
        let connections = stream::iter(sockets.into_iter().map(Ok)).inspect(|_| {
            let count = accepted.get() + 1;
            accepted.set(count);
            if count >= MAX_PENDING_HANDSHAKES {
                capacity_changed.notify_one();
            }
        });
        let mut incoming = Box::pin(negotiate_tls(
            connections,
            test_acceptor(),
            Duration::from_secs(60),
        ));

        for replaced in [false, true] {
            if replaced {
                // Free a worker slot while the inline handshake remains stalled.
                drop(peers.remove(1));
            }
            tokio::select! {
                biased;
                _ = incoming.next() => panic!("a stalled peer completed its handshake"),
                seen = timeout(TEST_TIMEOUT, capacity_changed.notified()) => seen.unwrap(),
            }
            assert_eq!(
                accepted.get(),
                MAX_PENDING_HANDSHAKES + usize::from(replaced)
            );
        }

        drop(incoming);
        timeout(TEST_TIMEOUT, async {
            for mut peer in peers {
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fatal_accept_error_waits_for_pending_handshake() {
        use rustls::pki_types::ServerName;

        let (acceptor, connector) = tls_test_endpoints();
        let (stalled, peer) = duplex(64);
        let (worker, worker_peer) = duplex(16 * 1024);
        let (report_fatal, fatal_seen) = oneshot::channel();
        let connections = stream::iter([
            Ok(stalled),
            Ok(worker),
            Err(io::ErrorKind::ConnectionAborted.into()),
            Err(io::ErrorKind::ConnectionRefused.into()),
            Err(io::ErrorKind::ConnectionReset.into()),
            Err(io::ErrorKind::Interrupted.into()),
        ])
        .chain(stream::once(async {
            report_fatal.send(()).unwrap();
            Err(io::ErrorKind::PermissionDenied.into())
        }))
        .chain(stream::once(async {
            panic!("polled after the fatal accept error")
        }));
        let incoming = negotiate_tls(connections, acceptor, Duration::from_secs(60));
        pin_mut!(incoming);
        let mut next = incoming.next();
        tokio::select! {
            biased;
            _ = &mut next => panic!("listener ended while a handshake was pending"),
            seen = timeout(TEST_TIMEOUT, fatal_seen) => seen.unwrap().unwrap(),
        }
        let connect = connector.connect(ServerName::try_from("localhost").unwrap(), worker_peer);
        let (server, client) = timeout(TEST_TIMEOUT, async { tokio::join!(next, connect) })
            .await
            .unwrap();
        assert!(server.unwrap().is_ok());
        assert!(client.is_ok());
        drop(peer);
        assert!(matches!(
            timeout(TEST_TIMEOUT, incoming.next()).await,
            Ok(Some(Err(error))) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(incoming.next().await.is_none());
    }

    #[tokio::test]
    #[should_panic(expected = "test worker handshake panic")]
    async fn worker_handshake_panic_reaches_accept_loop() {
        use std::task::{Context, Poll};

        use tokio::io::{AsyncRead, ReadBuf, join, sink};

        use super::{Pin, TLS_HANDSHAKE_TIMEOUT};

        struct PanicRead(bool);

        impl AsyncRead for PanicRead {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                assert!(!self.0, "test worker handshake panic");
                Poll::Pending
            }
        }

        let sockets = [false, true].map(|panics| Ok(join(PanicRead(panics), sink())));
        let incoming = negotiate_tls(
            stream::iter(sockets),
            test_acceptor(),
            TLS_HANDSHAKE_TIMEOUT,
        );
        pin_mut!(incoming);
        let _ = timeout(Duration::from_secs(5), incoming.next())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_finishing_after_deadline_is_discarded() {
        use futures_util::{StreamExt, pin_mut, stream};
        use rustls::pki_types::ServerName;
        use tokio::{
            io::duplex,
            time::{advance, timeout},
        };

        use super::{Duration, TLS_HANDSHAKE_TIMEOUT, negotiate_tls};

        let (acceptor, connector) = tls_test_endpoints();
        let (stalled, _stalled_peer) = duplex(64);
        let (ready, peer) = duplex(16 * 1024);
        let sockets = stream::iter([Ok(stalled), Ok(ready)]);
        let incoming = negotiate_tls(sockets, acceptor, TLS_HANDSHAKE_TIMEOUT);
        pin_mut!(incoming);
        let mut next = incoming.next();
        let connect = connector.connect(ServerName::try_from("localhost").unwrap(), peer);
        pin_mut!(connect);
        let watchdog = Duration::from_secs(5);
        let _client = timeout(watchdog, async {
            tokio::select! {
                biased;
                client = &mut connect => client.unwrap(),
                _ = &mut next => panic!("the server completed before the client"),
            }
        })
        .await
        .unwrap();

        // The client sent Finished. The server has yet to read it.
        advance(TLS_HANDSHAKE_TIMEOUT).await;
        assert!(timeout(watchdog, next).await.unwrap().is_none());
    }
}
