use futures_util::stream::{Stream, StreamExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::wrappers::TcpListenerStream;

pub(super) fn handshakes(
    connections: TcpListenerStream,
    acceptor: TlsAcceptor,
) -> impl Stream<Item = std::io::Result<TlsStream<TcpStream>>> {
    connections.filter_map(move |conn| {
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
    })
}
