use std::{io, sync::Arc, task::Poll};

use futures_util::{
    FutureExt, StreamExt, TryStreamExt,
    future::{try_join, try_join_all},
    poll, stream,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, DuplexStream, duplex},
    sync::Notify,
    time::{advance, timeout},
};
use tokio_rustls::{Connect, TlsAcceptor, TlsConnector};

use super::{LIMIT, TIMEOUT, handshakes};

fn endpoints() -> (TlsAcceptor, impl Fn(DuplexStream) -> Connect<DuplexStream>) {
    let pem = include_bytes!("../../testdata/localhost-test.pem");
    let cert = CertificateDer::from_pem_slice(pem).unwrap();
    let key = PrivateKeyDer::from_pem_slice(pem).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = crate::tls_config_builder()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from("localhost").unwrap();
    let connect = move |peer| connector.connect(name.clone(), peer);
    (TlsAcceptor::from(Arc::new(server)), connect)
}

async fn assert_closed(mut peer: DuplexStream) {
    let read = timeout(TIMEOUT / 10, peer.read_u8()).await.unwrap();
    assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(start_paused = true)]
async fn stalled_peer_does_not_block_a_ready_client() {
    let (acceptor, connect) = endpoints();
    let (stalled, _peer) = duplex(64);
    let (ready, peer) = duplex(16 * 1024);
    let sockets = stream::iter([Ok(stalled), Ok(ready)]).chain(stream::pending());
    let mut incoming = handshakes(sockets, acceptor);
    let pair = try_join(incoming.try_next(), connect(peer));
    let (server, _) = timeout(TIMEOUT / 2, pair).await.unwrap().unwrap();
    assert!(server.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_queue_drains_and_admits_another_client() {
    let (acceptor, connect) = endpoints();
    let (sockets, peers): (Vec<_>, Vec<_>) = (0..=LIMIT).map(|_| duplex(16 * 1024)).unzip();
    let sockets = stream::iter(sockets.into_iter().map(Ok));
    let mut incoming = handshakes(sockets, acceptor);
    assert!(poll!(incoming.next()).is_pending());
    let clients = try_join_all(peers.into_iter().map(connect));
    let all = try_join(incoming.try_collect::<Vec<_>>(), clients);
    let (done, _) = timeout(TIMEOUT, all).await.unwrap().unwrap();
    assert_eq!(done.len(), LIMIT + 1);
}

#[tokio::test(start_paused = true)]
async fn worker_expires_while_listener_is_idle() {
    let (inline, first) = duplex(64);
    let (worker, mut second) = duplex(64);
    let mut incoming = handshakes(stream::iter([Ok(inline), Ok(worker)]), endpoints().0);
    assert!(poll!(incoming.next()).is_pending());
    advance(TIMEOUT / 2).await;
    assert!(second.read_u8().now_or_never().is_none());
    advance(TIMEOUT / 2).await;
    assert_closed(second).await;
    assert!(incoming.next().await.is_none());
    assert_closed(first).await;
}

#[tokio::test(start_paused = true)]
async fn dropping_listener_cancels_pending_handshakes() {
    let (sockets, mut peers): (Vec<_>, Vec<_>) = (0..=LIMIT).map(|_| duplex(64)).unzip();
    let waiting = Notify::new();
    let sockets = stream::iter(sockets).enumerate().map(|(index, socket)| {
        if index == LIMIT {
            waiting.notify_one();
        }
        Ok(socket)
    });
    let mut incoming = handshakes(sockets, endpoints().0);
    assert!(poll!(incoming.next()).is_pending());
    assert!(waiting.notified().now_or_never().is_none());
    // A failed worker frees a slot while the first peer is still stalled.
    drop(peers.remove(1));
    tokio::select! {
        _ = incoming.next() => panic!("a stalled peer completed its handshake"),
        result = timeout(TIMEOUT / 2, waiting.notified()) => result.unwrap(),
    }
    drop(incoming);
    for peer in peers {
        assert_closed(peer).await;
    }
}

#[tokio::test(start_paused = true)]
async fn retry_then_drain_before_fatal_error() {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted, PermissionDenied,
    };
    let (acceptor, connect) = endpoints();
    let (stalled, first) = duplex(64);
    let (socket, peer) = duplex(16 * 1024);
    let fatal = Notify::new();
    let sockets = stream::iter([
        Ok(stalled),
        Ok(socket),
        Err(io::Error::from(ConnectionAborted)),
        Err(ConnectionRefused.into()),
        Err(ConnectionReset.into()),
        Err(Interrupted.into()),
        Err(PermissionDenied.into()),
    ])
    .inspect(|item| {
        if matches!(item, Err(e) if e.kind() == PermissionDenied) {
            fatal.notify_one();
        }
    })
    .chain(stream::poll_fn(|_| panic!("polled after fatal error")));
    let mut incoming = handshakes(sockets, acceptor);
    tokio::select! {
        _ = incoming.next() => panic!("listener ended with pending handshakes"),
        result = timeout(TIMEOUT / 2, fatal.notified()) => result.unwrap(),
    }
    let pair = try_join(incoming.try_next(), connect(peer));
    let (server, _) = timeout(TIMEOUT / 2, pair).await.unwrap().unwrap();
    assert!(server.is_some());
    drop(first);
    assert_eq!(
        incoming.next().await.unwrap().unwrap_err().kind(),
        PermissionDenied
    );
    assert!(incoming.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn late_finished_is_discarded() {
    let (acceptor, connect) = endpoints();
    let (socket, peer) = duplex(16 * 1024);
    let mut incoming = handshakes(stream::iter([Ok(socket)]), acceptor);
    let _client = tokio::select! {
        biased;
        result = connect(peer) => result.unwrap(),
        _ = incoming.next() => panic!("server completed before client"),
    };
    // The client sent Finished. The server must reject it at the deadline.
    advance(TIMEOUT).await;
    assert!(matches!(poll!(incoming.next()), Poll::Ready(None)));
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "worker read panic")]
async fn worker_panic_reaches_listener() {
    use std::{pin::Pin, task::Context};
    use tokio::io::{AsyncRead, ReadBuf, join, sink};

    struct Reader(bool);
    impl AsyncRead for Reader {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(!self.0, "worker read panic");
            Poll::Pending
        }
    }

    let sockets = [false, true].map(|fail| Ok(join(Reader(fail), sink())));
    let mut incoming = handshakes(stream::iter(sockets), endpoints().0);
    let _ = incoming.next().await;
}
