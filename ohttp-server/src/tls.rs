use std::{
    future::poll_fn,
    io,
    task::{Poll, ready},
    time::Duration,
};

use futures_util::{FutureExt, Stream, StreamExt, stream};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const LIMIT: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(10);

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

async fn handshake<I: AsyncRead + AsyncWrite + Unpin>(
    acceptor: TlsAcceptor,
    socket: I,
    expires: Instant,
) -> Option<TlsStream<I>> {
    let mut accept = acceptor.accept(socket);
    // Tokio's timeout polls the inner future first, even at the deadline.
    let tls = poll_fn(|cx| {
        if Instant::now() >= expires {
            return Poll::Ready(None);
        }
        accept.poll_unpin(cx).map(Some)
    });
    match timeout_at(expires, tls).await {
        Ok(Some(Ok(stream))) if Instant::now() < expires => return Some(stream),
        Ok(Some(Err(e))) => log::debug!("TLS handshake failed: {e}"),
        _ => log::debug!("TLS handshake timed out"),
    }
    None
}

/// Yield completed TLS connections while bounding the number of handshakes in flight.
pub(super) fn handshakes<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    connections: impl Stream<Item = io::Result<I>> + Unpin,
    acceptor: TlsAcceptor,
) -> impl Stream<Item = io::Result<TlsStream<I>>> {
    let mut incoming = Some(connections);
    // The usual single connection needs no worker task.
    let mut inline = None;
    let mut workers = JoinSet::new();
    let mut fatal = None;

    stream::poll_fn(move |cx| {
        loop {
            if let Some(task) = &mut inline
                && let Poll::Ready(result) = FutureExt::poll_unpin(task, cx)
            {
                inline = None;
                if let Some(stream) = result {
                    return Poll::Ready(Some(Ok(stream)));
                }
            }

            while let Poll::Ready(Some(result)) = workers.poll_join_next(cx) {
                match result {
                    Ok(Some(stream)) => return Poll::Ready(Some(Ok(stream))),
                    Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                    _ => {}
                }
            }

            // Hyper stops on an accept error. Drain accepted sockets first.
            let count = workers.len() + usize::from(inline.is_some());
            let listener = match &mut incoming {
                Some(listener) if count < LIMIT => listener,
                None if count == 0 => return Poll::Ready(fatal.take().map(Err)),
                _ => return Poll::Pending,
            };

            match ready!(listener.poll_next_unpin(cx)) {
                Some(Ok(socket)) => {
                    let expires = Instant::now() + TIMEOUT;
                    let task = handshake(acceptor.clone(), socket, expires);
                    if inline.is_none() {
                        inline = Some(Box::pin(task));
                    } else {
                        workers.spawn(task);
                    }
                }
                Some(Err(e)) if retryable(&e) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                end => {
                    fatal = end.and_then(Result::err);
                    incoming = None;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests;
