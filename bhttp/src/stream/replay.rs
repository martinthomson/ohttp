use std::{
    cmp::{max, min},
    io::Result as IoResult,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use futures::AsyncRead;

use crate::{Error, Res};

/// The default for the most that is retained while reading
/// control data or a field section; see [`AsyncMessage::set_replay_limit`](super::AsyncMessage::set_replay_limit).
pub const DEFAULT_REPLAY_LIMIT: usize = 65536;

/// A source that retains what is read from it until `commit()` is called.
/// Reading an item (control data or a field section) can be abandoned part way,
/// either because the future that was reading is dropped or because it failed.
/// The bytes of that item are then only held here, so `rewind()` makes it
/// possible to read the item again from its start.
///
/// At most `limit` bytes are retained.  An item that is larger than that
/// can still be read, but only by a single attempt that runs to completion.
pub(super) struct Replay<S> {
    src: S,
    /// The bytes that were read from `src` since the last call to `commit()`.
    buf: Vec<u8>,
    /// How much of `buf` has been passed on.
    pos: usize,
    /// The most that `buf` can hold.
    limit: usize,
    /// Whether anything is retained.  This is turned off for content,
    /// which is not read in a way that needs to be replayed.
    retain: bool,
    /// Set when more than `limit` bytes were read since the last call to `commit()`.
    /// What was retained is discarded at that point, so `rewind()` is not possible.
    overflow: bool,
}

impl<S> Replay<S> {
    pub(super) fn new(src: S) -> Self {
        Self {
            src,
            buf: Vec::new(),
            pos: 0,
            limit: DEFAULT_REPLAY_LIMIT,
            retain: true,
            overflow: false,
        }
    }

    /// Discard what is retained, because it cannot all be retained.
    fn discard(&mut self) {
        self.buf = Vec::new();
        self.pos = 0;
        self.overflow = true;
    }

    /// Change how much can be retained.
    pub(super) fn limit(&mut self, limit: usize) {
        self.limit = limit;
        if self.buf.len() > limit {
            self.discard();
        }
    }

    /// Go back to the point of the last call to `commit()`.
    /// This fails if more was read than could be retained.
    pub(super) fn rewind(&mut self) -> Res<()> {
        debug_assert!(self.retain, "rewinding when not retaining");
        if self.overflow {
            return Err(Error::LimitExceeded);
        }
        self.pos = 0;
        Ok(())
    }

    /// Mark everything that has been read as having been fully processed.
    pub(super) fn commit(&mut self) {
        self.buf.clear();
        self.pos = 0;
        self.overflow = false;
    }

    /// Mark everything that has been read as having been fully processed
    /// and turn retention on or off for what is read next.
    pub(super) fn retain(&mut self, retain: bool) {
        self.commit();
        self.retain = retain;
    }

    /// Retain bytes that were read from `src`.
    fn save(&mut self, data: &[u8]) {
        if !self.retain || self.overflow {
            return;
        }
        let len = self.buf.len() + data.len();
        if len > self.limit {
            self.discard();
            return;
        }
        // Grow the buffer as `Vec` would, but never beyond `limit`.
        if len > self.buf.capacity() {
            let target = min(max(len, self.buf.capacity() * 2), self.limit);
            self.buf.reserve_exact(target - self.buf.len());
        }
        self.buf.extend_from_slice(data);
        self.pos = self.buf.len();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        let this = &mut *self;

        // Start with what was retained ...
        let retained = &this.buf[this.pos..];
        let replayed = min(retained.len(), buf.len());
        if replayed > 0 {
            buf[..replayed].copy_from_slice(&retained[..replayed]);
            this.pos += replayed;
            return Poll::Ready(Ok(replayed));
        }

        // ... otherwise, read from the source, retaining what it provides.
        let read = ready!(pin!(&mut this.src).poll_read(cx, buf))?;
        this.save(&buf[..read]);
        Poll::Ready(Ok(read))
    }
}

#[cfg(test)]
mod test {
    use std::pin::pin;

    use futures::{FutureExt, StreamExt};
    use sync_async::{Dribble, Stutter, SyncRead, SyncResolve, SyncTryCollect};

    use crate::{Error, Message, Mode, StatusCode, stream::AsyncReadMessage};

    /// Discarding the stream of informational responses at any point,
    /// including when it is part way through reading one,
    /// leaves the message intact.
    #[test]
    fn informational_discard() {
        // A 103 with a field value that looks like a 200 response, then a 403.
        const MSG: &[u8] = &[3, 64, 103, 1, 97, 6, 64, 200, 1, 120, 1, 121, 0, 65, 147, 0];
        for polls in 0..=MSG.len() * 2 {
            let mut src = MSG;
            let mut msg = Message::async_read(Stutter::new(Dribble::new(&mut src)));
            {
                let mut info = pin!(msg.informational().fuse());
                for _ in 0..polls {
                    _ = info.next().now_or_never();
                }
            }
            let hdr = pin!(msg.header()).sync_resolve().unwrap();
            assert_eq!(hdr.control(), &403_u16);
            assert!(hdr.is_empty());
        }
    }

    /// Abandoning `header()` or `trailer()` part way leaves the message intact.
    #[test]
    fn header_trailer_discard() {
        // A 103, a 200 with one field, content, and a trailer with one field.
        const MSG: &[u8] = &[
            3, 64, 103, 1, 97, 1, 98, 0, 64, 200, 1, 99, 2, 64, 200, 0, 1, 100, 0, 1, 101, 2, 64,
            200, 0,
        ];
        for polls in 0..=MSG.len() * 2 {
            let mut src = MSG;
            let mut msg = Message::async_read(Stutter::new(Dribble::new(&mut src)));
            // Each of these attempts is abandoned after being polled once.
            let hdr = (0..polls)
                .find_map(|_| pin!(msg.header()).now_or_never())
                .unwrap_or_else(|| pin!(msg.header()).sync_resolve())
                .unwrap();
            assert_eq!(hdr.control(), &200_u16);
            assert_eq!(hdr.len(), 1);
            assert_eq!(hdr.get(b"c"), Some(&[64, 200][..]));

            assert_eq!(pin!(msg.body().unwrap()).sync_read_to_end(), b"d");

            let trailer = (0..polls)
                .find_map(|_| pin!(msg.trailer()).now_or_never())
                .unwrap_or_else(|| pin!(msg.trailer()).sync_resolve())
                .unwrap();
            assert_eq!(trailer.len(), 1);
            assert_eq!(trailer.get(b"e"), Some(&[64, 200][..]));
        }
    }

    /// Reading makes progress even if it is abandoned every time that it blocks.
    #[test]
    fn header_restart() {
        const MSG: &[u8] = &[1, 64, 200, 5, 1, 97, 2, 64, 200];
        let mut src = MSG;
        let mut msg = Message::async_read(Stutter::new(Dribble::new(&mut src)));
        let hdr = (0..=MSG.len() * 2)
            .find_map(|_| pin!(msg.header()).now_or_never())
            .unwrap()
            .unwrap();
        assert_eq!(hdr.control(), &200_u16);
        assert_eq!(hdr.get(b"a"), Some(&[64, 200][..]));
    }

    /// After a failure, reading does not continue from the point of failure.
    #[test]
    fn informational_error() {
        // A 103 with a malformed field section, then a 200.
        let mut src = &[1, 64, 103, 2, 5, 120, 64, 200, 0][..];
        let mut msg = Message::async_read(&mut src);
        for _ in 0..2 {
            let err = pin!(msg.header()).sync_resolve().unwrap_err();
            assert!(matches!(err, Error::Truncated));
        }
    }

    /// A response with a header field section that is about 40 bytes long.
    fn large_header() -> Vec<u8> {
        let mut m = Message::response(StatusCode::OK);
        m.put_header(b"n", [b'v'; 32]);
        m.write_content(b"content");
        let mut buf = Vec::new();
        m.write_bhttp(Mode::KnownLength, &mut buf).unwrap();
        buf
    }

    /// An item that is larger than the replay limit can be read in one attempt.
    #[test]
    fn replay_limit_one_attempt() {
        let buf = large_header();
        let mut msg = Message::async_read(Dribble::new(&buf[..]));
        msg.set_replay_limit(16);
        let hdr = msg.header().now_or_never().expect("not pending").unwrap();
        assert_eq!(hdr.get(b"n"), Some(&[b'v'; 32][..]));
        assert_eq!(pin!(msg.body().unwrap()).sync_read_to_end(), b"content");
        assert!(pin!(msg.trailer()).sync_resolve().unwrap().is_empty());
    }

    /// An item that fits within the replay limit can be read over multiple attempts.
    #[test]
    fn replay_limit_fits() {
        let buf = large_header();
        let mut msg = Message::async_read(Stutter::new(Dribble::new(&buf[..])));
        msg.set_replay_limit(64);
        let hdr = (0..buf.len() * 2)
            .find_map(|_| pin!(msg.header()).now_or_never())
            .unwrap()
            .unwrap();
        assert_eq!(hdr.get(b"n"), Some(&[b'v'; 32][..]));
    }

    /// Abandoning an attempt to read an item that is larger than the replay limit
    /// causes the message to fail, even after extra attempts.
    #[test]
    fn replay_limit_exceeded() {
        let buf = large_header();
        let mut msg = Message::async_read(Stutter::new(Dribble::new(&buf[..])));
        msg.set_replay_limit(16);
        let err = (0..buf.len() * 2)
            .find_map(|_| pin!(msg.header()).now_or_never())
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, Error::LimitExceeded));
        assert!(msg.src.buf.capacity() <= 16);

        // Nothing more can be read.
        let err = pin!(msg.header()).sync_resolve().unwrap_err();
        assert!(matches!(err, Error::InvalidState));
        let info = msg.informational().sync_collect::<Vec<_>>().unwrap();
        assert!(info.is_empty());
        assert!(matches!(msg.body(), Err(Error::InvalidState)));
        let err = pin!(msg.trailer()).sync_resolve().unwrap_err();
        assert!(matches!(err, Error::InvalidState));
    }

    /// The informational stream ends after producing a replay limit error.
    #[test]
    fn replay_limit_informational() {
        // A 103 with a field section that is 40 bytes long.
        let mut src = vec![1, 64, 103, 40, 1, b'n', 37];
        src.extend_from_slice(&[b'v'; 37]);
        src.extend_from_slice(&[64, 200, 0, 0]);
        let mut msg = Message::async_read(Stutter::new(Dribble::new(&src[..])));
        msg.set_replay_limit(16);
        // Each attempt drops the stream, which abandons the read in progress.
        let res = (0..src.len() * 2)
            .find_map(|_| pin!(msg.informational()).next().now_or_never())
            .unwrap();
        assert!(matches!(res, Some(Err(Error::LimitExceeded))));
        assert!(
            msg.informational()
                .sync_collect::<Vec<_>>()
                .unwrap()
                .is_empty()
        );

        // The same message is fine with no reader limit.
        let mut msg = Message::async_read(Stutter::new(Dribble::new(&src[..])));
        assert_eq!(
            msg.informational().sync_collect::<Vec<_>>().unwrap().len(),
            1
        );
        let hdr = pin!(msg.header()).sync_resolve().unwrap();
        assert_eq!(hdr.control().status(), Some(StatusCode::OK));
        assert_eq!(pin!(msg.body().unwrap()).sync_read_to_end(), [] as [u8; 0]);
        assert!(pin!(msg.trailer()).sync_resolve().unwrap().is_empty());
    }

    /// Content is not retained.
    #[test]
    fn content_not_retained() {
        const BODY: &[u8] = &[0x5a; 64];
        let mut m = Message::response(StatusCode::OK);
        m.write_content(BODY);
        let mut buf = Vec::new();
        m.write_bhttp(Mode::IndeterminateLength, &mut buf).unwrap();

        let mut msg = Message::async_read(Stutter::new(Dribble::new(&buf[..])));
        msg.set_replay_limit(16);
        pin!(msg.header()).sync_resolve().unwrap();
        assert_eq!(pin!(msg.body().unwrap()).sync_read_exact(32), &BODY[..32]);
        assert_eq!(msg.src.buf, [] as [u8; 0]);
        assert!(!msg.src.overflow);
        assert_eq!(pin!(msg.body().unwrap()).sync_read_to_end(), &BODY[32..]);
        assert!(pin!(msg.trailer()).sync_resolve().unwrap().is_empty());
    }
}
