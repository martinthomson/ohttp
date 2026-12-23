#![allow(clippy::incompatible_msrv)] // Until I can make MSRV conditional on feature choice.

use std::{
    cmp::min,
    io::{Cursor, Error as IoError, ErrorKind, Result as IoResult},
    mem,
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures::{AsyncRead, AsyncWrite};
use pin_project::pin_project;

use crate::{
    Aead, Error, HpkeConfig, HpkeR, HpkeS, KeyConfig, KeyId, Mode, PublicKey, REQUEST_HEADER_LEN,
    SymKey, build_info,
    crypto::{Decrypt, Encrypt},
    entropy,
    err::{Res, duplicate_io},
    export_secret, fill_random, make_aead,
};

/// The info string for a chunked request.
pub(crate) const INFO_REQUEST: &[u8] = b"message/bhttp chunked request";
/// The exporter label for a chunked response.
pub(crate) const LABEL_RESPONSE: &[u8] = b"message/bhttp chunked response";
/// The length of the plaintext of the largest chunk that is permitted.
const MAX_CHUNK_PLAINTEXT: usize = 1 << 14;
const CHUNK_AAD: &[u8] = b"";
const FINAL_CHUNK_AAD: &[u8] = b"final";
/// The largest response nonce, `max(Nn, Nk)`, over all supported AEADs.
/// AES-256-GCM and ChaCha20-Poly1305 have `Nk = 32`.
const MAX_ENTROPY: usize = 32;

#[allow(clippy::unnecessary_wraps)]
fn ioerror<T, E>(e: E) -> Poll<IoResult<T>>
where
    Error: From<E>,
{
    Poll::Ready(Err(IoError::other(Error::from(e))))
}

#[pin_project(project = ChunkWriterProjection)]
struct ChunkWriter<D, E> {
    #[pin]
    dst: D,
    cipher: E,
    buf: Vec<u8>,
    closed: bool,
}

impl<D, E> ChunkWriter<D, E> {
    fn write_len(w: &mut [u8], len: usize) -> &[u8] {
        let v: u64 = len.try_into().unwrap();
        let (v, len) = match () {
            () if v < (1 << 6) => (v, 1),
            () if v < (1 << 14) => (v | (1 << 14), 2),
            () if v < (1 << 30) => (v | (2 << 30), 4),
            () if v < (1 << 62) => (v | (3 << 62), 8),
            () => panic!("varint value too large"),
        };
        w[..len].copy_from_slice(&v.to_be_bytes()[(8 - len)..]);
        &w[..len]
    }
}

impl<D: AsyncWrite, C: Encrypt> ChunkWriter<D, C> {
    /// Flush our buffer.
    /// Returns `Poll::Pending` when blocked,
    /// `Poll::Ready(Ok(()))` when flushed,
    /// and `Poll::Ready(Err(..))` when it encounters an error.
    fn flush(
        this: &mut ChunkWriterProjection<'_, D, C>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), IoError>> {
        if this.buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.dst.as_mut().poll_write(cx, &this.buf[..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    // The underlying writer will not accept any more data.
                    // Trying again would mean looping here forever.
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(len)) => {
                    if len < this.buf.len() {
                        // We've written something to the underlying writer,
                        // which is probably blocked.
                        // We could return `Poll::Pending`,
                        // but that would mean taking responsibility
                        // for calling `cx.waker().wake()`
                        // when more space comes available.
                        //
                        // So, rather than do that, loop.
                        // If the underlying writer is truly blocked,
                        // it assumes responsibility for waking the task.
                        *this.buf = this.buf.split_off(len);
                    } else {
                        this.buf.clear();
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn write_chunk(
        this: &mut ChunkWriterProjection<'_, D, C>,
        cx: &mut Context<'_>,
        input: &[u8],
        last: bool,
    ) -> IoResult<usize> {
        let aad = if last { FINAL_CHUNK_AAD } else { CHUNK_AAD };
        let mut ct = this.cipher.seal(aad, input).map_err(IoError::other)?;
        let (len, written) = if last {
            (0, 0)
        } else {
            (ct.len(), input.len())
        };

        let mut len_buf = [0; 8];
        let len = Self::write_len(&mut len_buf[..], len);
        let w = match this.dst.as_mut().poll_write(cx, len) {
            Poll::Pending => 0,
            Poll::Ready(Ok(w)) => w,
            Poll::Ready(e @ Err(_)) => return e,
        };

        if w < len.len() {
            this.buf.extend_from_slice(&len[w..]);
            this.buf.append(&mut ct);
        } else {
            match this.dst.as_mut().poll_write(cx, &ct[..]) {
                Poll::Pending => {
                    *this.buf = ct;
                }
                Poll::Ready(Ok(w)) => {
                    *this.buf = ct.split_off(w);
                }
                Poll::Ready(e @ Err(_)) => return e,
            }
        }
        Ok(written)
    }
}

impl<D: AsyncWrite, C: Encrypt> AsyncWrite for ChunkWriter<D, C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<IoResult<usize>> {
        let mut this = self.project();
        if *this.closed {
            return ioerror(Error::WriteAfterClose);
        }
        // A zero-length non-final chunk is forbidden, so an empty write is a no-op.
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // We have buffered data, so dump it into the output directly.
        ready!(Self::flush(&mut this, cx))?;

        // Now encipher a chunk.
        let len = min(input.len(), MAX_CHUNK_PLAINTEXT);
        Poll::Ready(Self::write_chunk(&mut this, cx, &input[..len], false))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        let mut this = self.project();
        ready!(Self::flush(&mut this, cx))?;
        this.dst.as_mut().poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        let mut this = self.project();
        ready!(Self::flush(&mut this, cx))?;
        if !*this.closed {
            *this.closed = true;
            if let Err(e) = Self::write_chunk(&mut this, cx, &[], true) {
                return Poll::Ready(Err(e));
            }
            // `write_chunk` might have buffered some data after being blocked.
            // We have to try to write that out here (see `flush()` for details).
            let flushed = Self::flush(&mut this, cx);
            if matches!(flushed, Poll::Pending | Poll::Ready(Err(_))) {
                return flushed;
            }
        }
        this.dst.as_mut().poll_close(cx)
    }
}

#[pin_project(project = ClientProjection)]
pub struct ClientRequest<D> {
    #[pin]
    writer: ChunkWriter<D, HpkeS>,
}

impl<D> ClientRequest<D> {
    /// Start the processing of a stream.
    pub fn start(dst: D, config: HpkeConfig, key_id: KeyId, pk: &PublicKey) -> Res<Self> {
        let info = build_info(INFO_REQUEST, key_id, config)?;
        let hpke = HpkeS::new(config, pk, &info)?;

        let mut header = Vec::from(&info[INFO_REQUEST.len() + 1..]);
        debug_assert_eq!(header.len(), REQUEST_HEADER_LEN);

        let mut e = hpke.enc()?;
        header.append(&mut e);

        Ok(Self {
            writer: ChunkWriter {
                dst,
                cipher: hpke,
                buf: header,
                closed: false,
            },
        })
    }

    /// Get an object that can be used to process the response.
    ///
    /// While this can be used while sending the request,
    /// doing so creates a risk of revealing unwanted information to the gateway.
    /// That includes the round trip time between client and gateway,
    /// which might reveal information about the location of the client.
    pub fn response<R>(&self, src: R) -> Res<ClientResponse<R>> {
        let enc = self.writer.cipher.enc()?;
        let secret = export_secret(
            &self.writer.cipher,
            LABEL_RESPONSE,
            self.writer.cipher.config(),
        )?;
        Ok(ClientResponse {
            src,
            config: self.writer.cipher.config(),
            state: ClientResponseState::Header {
                enc,
                secret,
                nonce: [0; MAX_ENTROPY],
                read: 0,
            },
        })
    }
}

impl<D: AsyncWrite> AsyncWrite for ClientRequest<D> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<IoResult<usize>> {
        self.project().writer.as_mut().poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.project().writer.as_mut().poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.project().writer.as_mut().poll_close(cx)
    }
}

enum ChunkReader {
    /// Part-way through reading a length field.
    Length { len: [u8; 8], offset: usize },
    /// A chunk of encrypted data is incomplete and being buffered.
    EncryptedData {
        buf: Vec<u8>,
        offset: usize,
        length: usize,
    },
    /// The reader has not finished reading cleartext data.
    CleartextData {
        buf: Vec<u8>,
        offset: usize,
        last: bool,
    },
    /// The end of the stream has been delivered.
    Done,
    /// The stream is broken and cannot be resumed, so every read
    /// returns a copy of the error that broke it.
    Broken(IoError),
}

impl ChunkReader {
    fn length() -> Self {
        Self::Length {
            len: [0; 8],
            offset: 0,
        }
    }

    fn data(length: usize) -> Self {
        // Avoid use `with_capacity` here.  Only allocate when necessary.
        // We might be able to into the buffer we're given instead, to save an allocation.
        Self::EncryptedData {
            buf: Vec::new(),
            // Note that because we're allocating the full chunk,
            // we need to track what has been used.
            offset: 0,
            length,
        }
    }

    fn read_fixed<S: AsyncRead>(
        mut src: Pin<&mut S>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        offset: &mut usize,
    ) -> Option<Poll<IoResult<usize>>> {
        while *offset < buf.len() {
            // Read any remaining bytes of the length.
            match src.as_mut().poll_read(cx, &mut buf[*offset..]) {
                Poll::Pending => return Some(Poll::Pending),
                Poll::Ready(Ok(0)) => {
                    return Some(ioerror(Error::Truncated));
                }
                Poll::Ready(Ok(r)) => {
                    *offset += r;
                }
                e @ Poll::Ready(Err(_)) => return Some(e),
            }
        }
        None
    }

    fn read_length0<S: AsyncRead>(
        &mut self,
        mut src: Pin<&mut S>,
        cx: &mut Context<'_>,
    ) -> Option<Poll<IoResult<usize>>> {
        let Self::Length { len, offset } = self else {
            return None;
        };
        if *offset > 0 {
            return None;
        }

        let res = Self::read_fixed(src.as_mut(), cx, &mut len[..1], offset);
        if res.is_some() {
            return res;
        }

        let form = len[0] >> 6;
        if form == 0 {
            *self = Self::data(usize::from(len[0]));
        } else {
            let v = mem::replace(&mut len[0], 0) & 0x3f;
            let i = match form {
                1 => 6,
                2 => 4,
                3 => 0,
                _ => unreachable!(),
            };
            len[i] = v;
            *offset = i + 1;
        }
        None
    }

    fn read_length<S: AsyncRead, C: Decrypt>(
        &mut self,
        mut src: Pin<&mut S>,
        cx: &mut Context<'_>,
        aead: &mut C,
    ) -> Option<Poll<IoResult<usize>>> {
        // Read the first byte.
        let res = self.read_length0(src.as_mut(), cx);
        if res.is_some() {
            return res;
        }

        let Self::Length { len, offset } = self else {
            return None;
        };

        let res = Self::read_fixed(src.as_mut(), cx, &mut len[..], offset);
        if res.is_some() {
            return res;
        }

        let remaining = match usize::try_from(u64::from_be_bytes(*len)) {
            Ok(remaining) => remaining,
            Err(e) => return Some(ioerror(e)),
        };
        if remaining > MAX_CHUNK_PLAINTEXT + aead.alg().n_t() {
            return Some(ioerror(Error::ChunkTooLarge));
        }

        *self = Self::data(remaining);
        None
    }

    /// Optional optimization that reads a single chunk into the output buffer.
    fn read_into_output<S: AsyncRead, C: Decrypt>(
        &mut self,
        mut src: Pin<&mut S>,
        cx: &mut Context<'_>,
        aead: &mut C,
        output: &mut [u8],
    ) -> Option<Poll<IoResult<usize>>> {
        let Self::EncryptedData {
            buf,
            offset,
            length,
        } = self
        else {
            return None;
        };
        if *length == 0 || *offset > 0 || output.len() < *length {
            // We need to pull in a complete chunk in one go for this to be worthwhile.
            return None;
        }

        match src.as_mut().poll_read(cx, &mut output[..*length]) {
            Poll::Pending => Some(Poll::Pending),
            Poll::Ready(Ok(0)) => Some(ioerror(Error::Truncated)),
            Poll::Ready(Ok(r)) => {
                if r == *length {
                    let pt = match aead.open(CHUNK_AAD, &output[..r]) {
                        Ok(pt) => pt,
                        Err(e) => return Some(ioerror(e)),
                    };
                    if pt.is_empty() {
                        // A zero-length non-final chunk is treated as a decryption error.
                        return Some(ioerror(Error::EmptyChunk));
                    }
                    output[..pt.len()].copy_from_slice(&pt);
                    *self = Self::length();
                    Some(Poll::Ready(Ok(pt.len())))
                } else {
                    buf.reserve_exact(*length);
                    buf.extend_from_slice(&output[..r]);
                    buf.resize(*length, 0);
                    *offset += r;
                    None
                }
            }
            e @ Poll::Ready(Err(_)) => Some(e),
        }
    }

    /// Provide any decrypted cleartext that we were unable to deliver
    /// on previous calls to `read()`.
    fn deliver_cleartext(&mut self, output: &mut [u8]) -> Option<usize> {
        let Self::CleartextData { buf, offset, last } = self else {
            return None;
        };

        if *offset + output.len() < buf.len() {
            // `output` is too small for the chunk, fill it and update the offset.
            output.copy_from_slice(&buf[*offset..*offset + output.len()]);
            *offset += output.len();
            Some(output.len())
        } else {
            // Deliver what we have remaining.
            //
            // Note that this could, by using a different return status,
            // allow `read()` function to continue reading.
            // However, that complicates the code more than is really worth it.
            let len = buf.len() - *offset;
            output[..len].copy_from_slice(&buf[*offset..]);
            if *last {
                *self = Self::Done;
            } else {
                *self = Self::length();
            }
            Some(len)
        }
    }

    /// Read from the stream.
    ///
    /// Any error leaves the reader in an inconsistent state:
    /// data might have been consumed from `src` or the AEAD might have advanced.
    /// So, after an error, every subsequent read returns a copy of that error.
    /// The exception is an I/O error from `src` of a kind that indicates
    /// that the read can be retried; the reader consumes nothing in that case.
    fn read<S: AsyncRead, C: Decrypt>(
        &mut self,
        src: Pin<&mut S>,
        cx: &mut Context<'_>,
        cipher: &mut C,
        output: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        if let Self::Broken(e) = self {
            return Poll::Ready(Err(duplicate_io(e)));
        }
        let res = self.read_chunks(src, cx, cipher, output);
        if let Poll::Ready(Err(e)) = &res
            && !matches!(
                e.kind(),
                ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
            )
        {
            *self = Self::Broken(duplicate_io(e));
        }
        res
    }

    fn read_chunks<S: AsyncRead, C: Decrypt>(
        &mut self,
        mut src: Pin<&mut S>,
        cx: &mut Context<'_>,
        cipher: &mut C,
        output: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        if let Some(delivered) = self.deliver_cleartext(output) {
            return Poll::Ready(Ok(delivered));
        }

        while !matches!(self, Self::Done) {
            if let Some(res) = self.read_length(src.as_mut(), cx, cipher) {
                return res;
            }

            // Read data.
            if let Some(res) = self.read_into_output(src.as_mut(), cx, cipher, output) {
                return res;
            }

            let Self::EncryptedData {
                buf,
                offset,
                length,
            } = self
            else {
                unreachable!();
            };

            // Allocate now as needed.
            let last = *length == 0;
            let max = MAX_CHUNK_PLAINTEXT + cipher.alg().n_t();
            if buf.is_empty() {
                // This is subtle.  On the final chunk, the reading (below)
                // reads until a poll returns a stream end (i.e., `Ok(0)`).
                // If `buf` is `max` bytes exactly, we will get `Ok(0)`
                // when that buffer is filled and we will falsely believe
                // that the stream is complete, when there could be more data.
                // So we allocate one byte extra and then check for overflow.
                let sz = if last { max + 1 } else { *length };
                buf.resize(sz, 0);
            }
            if last && *offset > max {
                // We can only validate final chunk size after reading.
                return ioerror(Error::ChunkTooLarge);
            }

            match src.as_mut().poll_read(cx, &mut buf[*offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    if last {
                        buf.truncate(*offset);
                    } else {
                        return ioerror(Error::Truncated);
                    }
                }
                Poll::Ready(Ok(r)) => {
                    *offset += r;
                    if last || *offset < *length {
                        continue; // Keep reading
                    }
                }
                e @ Poll::Ready(Err(_)) => return e,
            }

            let aad = if last { FINAL_CHUNK_AAD } else { CHUNK_AAD };
            let pt = cipher.open(aad, buf).map_err(IoError::other)?;

            let delivered = if pt.len() > output.len() {
                output.copy_from_slice(&pt[..output.len()]);
                // Buffer any undelivered cleartext data.
                *self = Self::CleartextData {
                    buf: pt[output.len()..].to_vec(),
                    offset: 0,
                    last,
                };
                output.len()
            } else {
                if !last && pt.is_empty() {
                    // A zero-length non-final chunk is treated as a decryption error.
                    return ioerror(Error::EmptyChunk);
                }
                output[..pt.len()].copy_from_slice(&pt);
                if last {
                    *self = Self::Done;
                } else {
                    *self = Self::length();
                }
                pt.len()
            };
            return Poll::Ready(Ok(delivered));
        }

        Poll::Ready(Ok(0))
    }
}

enum ServerRequestState {
    HpkeConfig {
        buf: [u8; 7],
        read: usize,
    },
    Enc {
        config: HpkeConfig,
        info: Vec<u8>,
        read: usize,
    },
    Body {
        hpke: HpkeR,
        state: ChunkReader,
    },
}

#[pin_project(project = ServerRequestProjection)]
pub struct ServerRequest<S> {
    #[pin]
    src: S,
    key_config: KeyConfig,
    enc: Vec<u8>,
    state: ServerRequestState,
}

impl<S> ServerRequest<S> {
    pub fn new(key_config: KeyConfig, src: S) -> Self {
        Self {
            src,
            key_config,
            enc: Vec::new(),
            state: ServerRequestState::HpkeConfig {
                buf: [0; 7],
                read: 0,
            },
        }
    }

    /// Get a response that wraps the given async write instance.
    /// This fails with an error if the request header hasn't been processed.
    /// This condition is not exposed through a future anywhere,
    /// but you can wait for the first byte of data.
    pub fn response<D>(&self, dst: D) -> Res<ServerResponse<D>> {
        let ServerRequestState::Body { hpke, state: _ } = &self.state else {
            return Err(Error::NotReady);
        };

        let mut response_nonce = vec![0; entropy(hpke.config())];
        fill_random(&mut response_nonce);
        let aead = make_aead(
            Mode::Encrypt,
            hpke.config(),
            &export_secret(hpke, LABEL_RESPONSE, hpke.config())?,
            &self.enc,
            &response_nonce,
        )?;
        Ok(ServerResponse {
            writer: ChunkWriter {
                dst,
                cipher: aead,
                buf: response_nonce,
                closed: false,
            },
        })
    }
}

impl<S: AsyncRead> ServerRequest<S> {
    fn read_config(
        this: &mut ServerRequestProjection<'_, S>,
        cx: &mut Context<'_>,
    ) -> Option<Poll<IoResult<usize>>> {
        let ServerRequestState::HpkeConfig { buf, read } = this.state else {
            return None;
        };

        let res = ChunkReader::read_fixed(this.src.as_mut(), cx, &mut buf[..], read);
        if res.is_some() {
            return res;
        }

        let config = match this
            .key_config
            .decode_hpke_config(&mut Cursor::new(&buf[..]))
        {
            Ok(cfg) => cfg,
            Err(e) => return Some(ioerror(e)),
        };
        let info = match build_info(INFO_REQUEST, this.key_config.key_id(), config) {
            Ok(info) => info,
            Err(e) => return Some(ioerror(e)),
        };
        this.enc.resize(config.kem().n_enc(), 0);

        *this.state = ServerRequestState::Enc {
            config,
            info,
            read: 0,
        };
        None
    }

    fn read_enc(
        this: &mut ServerRequestProjection<'_, S>,
        cx: &mut Context<'_>,
    ) -> Option<Poll<IoResult<usize>>> {
        let ServerRequestState::Enc { config, info, read } = this.state else {
            return None;
        };

        let res = ChunkReader::read_fixed(this.src.as_mut(), cx, &mut this.enc[..], read);
        if res.is_some() {
            return res;
        }

        let hpke = match HpkeR::new(
            *config,
            this.key_config.public_key(),
            this.key_config.secret_key().unwrap(),
            this.enc,
            info,
        ) {
            Ok(hpke) => hpke,
            Err(e) => return Some(ioerror(e)),
        };

        *this.state = ServerRequestState::Body {
            hpke,
            state: ChunkReader::length(),
        };
        None
    }
}

impl<S: AsyncRead> AsyncRead for ServerRequest<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        let mut this = self.project();
        if let Some(res) = Self::read_config(&mut this, cx) {
            return res;
        }

        if let Some(res) = Self::read_enc(&mut this, cx) {
            return res;
        }

        if let ServerRequestState::Body { hpke, state } = this.state {
            state.read(this.src, cx, hpke, output)
        } else {
            Poll::Ready(Ok(0))
        }
    }
}

#[pin_project(project = ServerResponseProjection)]
pub struct ServerResponse<D> {
    #[pin]
    writer: ChunkWriter<D, Aead>,
}

impl<D: AsyncWrite> AsyncWrite for ServerResponse<D> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<IoResult<usize>> {
        self.project().writer.as_mut().poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.project().writer.as_mut().poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.project().writer.as_mut().poll_close(cx)
    }
}

enum ClientResponseState {
    Header {
        enc: Vec<u8>,
        secret: SymKey,
        nonce: [u8; MAX_ENTROPY],
        read: usize,
    },
    Body {
        aead: Aead,
        state: ChunkReader,
    },
}

#[pin_project(project = ClientResponseProjection)]
pub struct ClientResponse<S> {
    #[pin]
    src: S,
    config: HpkeConfig,
    state: ClientResponseState,
}

impl<S: AsyncRead> ClientResponse<S> {
    fn read_nonce(
        this: &mut ClientResponseProjection<'_, S>,
        cx: &mut Context<'_>,
    ) -> Option<Poll<IoResult<usize>>> {
        let ClientResponseState::Header {
            enc,
            secret,
            nonce,
            read,
        } = this.state
        else {
            return None;
        };

        let nonce = &mut nonce[..entropy(*this.config)];
        let res = ChunkReader::read_fixed(this.src.as_mut(), cx, nonce, read);
        if res.is_some() {
            return res;
        }

        let aead = match make_aead(Mode::Decrypt, *this.config, secret, enc, nonce) {
            Ok(aead) => aead,
            Err(e) => return Some(ioerror(e)),
        };

        *this.state = ClientResponseState::Body {
            aead,
            state: ChunkReader::length(),
        };
        None
    }
}

impl<S: AsyncRead> AsyncRead for ClientResponse<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        let mut this = self.project();
        if let Some(res) = Self::read_nonce(&mut this, cx) {
            return res;
        }

        if let ClientResponseState::Body { aead, state } = this.state {
            state.read(this.src, cx, aead, output)
        } else {
            Poll::Ready(Ok(0))
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        cmp::max,
        io::{Error as IoError, ErrorKind, Result as IoResult},
        mem::discriminant,
        pin::{Pin, pin},
        task::{Context, Poll},
    };

    use futures::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        io::{Cursor, ReadHalf, WriteHalf},
    };
    use log::trace;
    use pin_project::pin_project;
    use sync_async::{
        Dribble, Pipe, SplitAt, Stutter, SyncRead, SyncResolve, Unadapt, noop_context,
    };

    use super::ChunkWriter;
    use crate::{
        ClientRequest, Error, Hex, KeyConfig, Server, SymmetricSuite,
        hpke::{Aead, Kdf, Kem},
        stream::MAX_CHUNK_PLAINTEXT,
        test::{KEM, KEY_ID, REQUEST, RESPONSE, SYMMETRIC, init, make_config, make_mismatched},
    };

    #[test]
    fn request_response() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("Config: {}", Hex(&encoded_config));

        // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();

        trace!("Request: {}", Hex(REQUEST));
        let enc_request = request_read.sync_read_to_end();
        trace!("Encapsulated Request: {}", Hex(&enc_request));

        // The server receives a request.
        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        assert_eq!(server_request.sync_read_to_end(), REQUEST);

        // The server sends a response.
        let (mut response_read, response_write) = Pipe::new();
        let mut server_response = server_request.response(response_write).unwrap();
        server_response.write_all(RESPONSE).sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();

        let enc_response = response_read.sync_read_to_end();
        trace!("Encapsulated Response: {}", Hex(&enc_response));

        // The client receives a response.
        let mut client_response = client_request.response(&enc_response[..]).unwrap();
        let response_buf = client_response.sync_read_to_end();
        assert_eq!(response_buf, RESPONSE);
        trace!("Response: {}", Hex(&response_buf));
    }

    /// Run the `request_response` test, but do it with streams that are one byte apiece
    /// on the output side.
    #[test]
    fn dribble_out() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("Config: {}", Hex(&encoded_config));

        // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let request_write = Stutter::new(Dribble::new(request_write));
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();

        trace!("Request: {}", Hex(REQUEST));
        let enc_request = request_read.sync_read_to_end();
        trace!("Encapsulated Request: {}", Hex(&enc_request));

        // The server receives a request.
        let enc_req_stream = Stutter::new(Dribble::new(&enc_request[..]));
        let mut server_request = server.decapsulate_stream(enc_req_stream);
        assert_eq!(server_request.sync_read_to_end(), REQUEST);

        // The server sends a response.
        let (mut response_read, response_write) = Pipe::new();
        let response_write = Stutter::new(Dribble::new(response_write));
        let mut server_response = server_request.response(response_write).unwrap();
        server_response.write_all(RESPONSE).sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();

        let enc_response = response_read.sync_read_to_end();
        trace!("Encapsulated Response: {}", Hex(&enc_response));

        // The client receives a response.
        let enc_resp_stream = Stutter::new(Dribble::new(&enc_response[..]));
        let mut client_response = client_request.response(enc_resp_stream).unwrap();
        let response_buf = client_response.sync_read_to_end();
        assert_eq!(response_buf, RESPONSE);
        trace!("Response: {}", Hex(&response_buf));
    }

    fn write_wrapped<S, W, T>(s: S, w: W, data: &[u8]) -> S
    where
        S: AsyncWrite + AsyncWriteExt + Unpin,
        W: FnOnce(S) -> T,
        T: AsyncWrite + AsyncWriteExt + Unpin + Unadapt<S = S>,
    {
        let mut s = w(s);
        s.write_all(data).sync_resolve().unwrap();
        s.close().sync_resolve().unwrap();
        s.unadapt()
    }

    fn read_wrapped<S, W, T>(s: S, w: W) -> (Vec<u8>, S)
    where
        S: AsyncRead + AsyncReadExt + Unpin,
        W: FnOnce(S) -> T,
        T: AsyncRead + AsyncReadExt + Unpin + Unadapt<S = S>,
    {
        let mut s = w(s);
        (s.sync_read_to_end(), s.unadapt())
    }

    /// With each on its own, Stutter and Dribble don't cause the code to do anything differently.
    /// You need both in order to effect a change in the way that the streaming code operates.
    #[pin_project]
    struct StutterDribble<S> {
        #[pin]
        s: Stutter<Dribble<S>>,
    }

    impl<S> StutterDribble<S> {
        fn new(s: S) -> Self {
            Self {
                s: Stutter::new(Dribble::new(s)),
            }
        }
    }

    impl<S> Unadapt for StutterDribble<S> {
        type S = S;
        fn unadapt(self) -> Self::S {
            self.s.unadapt().unadapt()
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for StutterDribble<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<IoResult<usize>> {
            let this = self.project();
            this.s.poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for StutterDribble<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<IoResult<usize>> {
            self.project().s.poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            self.project().s.poll_flush(cx)
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            self.project().s.poll_close(cx)
        }
    }

    /// Run the `request_response` test, but do it with streams that are one byte apiece
    /// on the input side.  This is the one that produces the most output.
    #[test]
    fn dribble_in() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("Config: {}", Hex(&encoded_config));

        // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let client_request = client.encapsulate_stream(request_write).unwrap();
        let client_request = write_wrapped(client_request, StutterDribble::new, REQUEST);

        trace!("Request: {}", Hex(REQUEST));
        let enc_request = request_read.sync_read_to_end();
        trace!("Encapsulated Request: {}", Hex(&enc_request));

        // The server receives a request.
        let enc_req_stream = &enc_request[..];
        let server_request = server.decapsulate_stream(enc_req_stream);
        let (request_data, server_request) = read_wrapped(server_request, StutterDribble::new);
        assert_eq!(request_data, REQUEST);

        // The server sends a response.
        let (mut response_read, response_write) = Pipe::new();
        let server_response = server_request.response(response_write).unwrap();
        _ = write_wrapped(server_response, StutterDribble::new, RESPONSE);

        let enc_response = response_read.sync_read_to_end();
        trace!("Encapsulated Response: {}", Hex(&enc_response));

        // The client receives a response.
        let client_response = client_request.response(&enc_response[..]).unwrap();
        let (response_data, _) = read_wrapped(client_response, StutterDribble::new);
        assert_eq!(response_data, RESPONSE);
        trace!("Response: {}", Hex(&response_data));
    }

    /// Read request and response chunks whose lengths are multi-byte varints
    /// from a source that returns one byte at a time and blocks after every byte,
    /// so that the length varint is split across polls.
    /// The `dribble_in` test wraps the reader rather than the source
    /// and `dribble_out` uses a source that is too short for multi-byte lengths.
    /// Each body is a single chunk: the ciphertext is 16 bytes longer than the body.
    /// 47 is the longest body with a one-byte length (control),
    /// 48 is the shortest with a two-byte length,
    /// and `MAX_CHUNK_PLAINTEXT` needs a four-byte length.
    #[test]
    fn dribble_read_large() {
        const LARGE: &[u8] = &[7; MAX_CHUNK_PLAINTEXT];
        init();

        for len in [47, 48, 100, MAX_CHUNK_PLAINTEXT] {
            trace!("Body length: {len}");
            let msg = &LARGE[..len];

            let server_config = make_config();
            let server = Server::new(server_config).unwrap();
            let encoded_config = server.config().encode().unwrap();

            // The client sends a request.
            let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
            let (mut request_read, request_write) = Pipe::new();
            let mut client_request = client.encapsulate_stream(request_write).unwrap();
            client_request.write_all(msg).sync_resolve().unwrap();
            client_request.close().sync_resolve().unwrap();
            let enc_request = request_read.sync_read_to_end();

            // The server receives a request, one byte at a time.
            let enc_req_stream = StutterDribble::new(&enc_request[..]);
            let mut server_request = server.decapsulate_stream(enc_req_stream);
            assert_eq!(server_request.sync_read_to_end(), msg, "request {len}");

            // The server sends a response.
            let (mut response_read, response_write) = Pipe::new();
            let mut server_response = server_request.response(response_write).unwrap();
            server_response.write_all(msg).sync_resolve().unwrap();
            server_response.close().sync_resolve().unwrap();
            let enc_response = response_read.sync_read_to_end();

            // The client receives a response, one byte at a time.
            let enc_resp_stream = StutterDribble::new(&enc_response[..]);
            let mut client_response = client_request.response(enc_resp_stream).unwrap();
            assert_eq!(client_response.sync_read_to_end(), msg, "response {len}");
        }
    }

    /// Run the `request_response` test, but do it with streams that are one byte apiece
    /// on the input side.  This is the one that produces the most output.
    #[test]
    fn split_in() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("Config: {}", Hex(&encoded_config));

        // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let client_request = client.encapsulate_stream(request_write).unwrap();
        let client_request = write_wrapped(
            client_request,
            |s| SplitAt::new(s, REQUEST.len() / 2),
            REQUEST,
        );

        trace!("Request: {}", Hex(REQUEST));
        let enc_request = request_read.sync_read_to_end();
        trace!("Encapsulated Request: {}", Hex(&enc_request));

        // The server receives a request.
        let enc_req_stream = &enc_request[..];
        let server_request = server.decapsulate_stream(enc_req_stream);
        let (request_data, server_request) = read_wrapped(server_request, Stutter::new);
        assert_eq!(request_data, REQUEST);

        // The server sends a response.
        let (mut response_read, response_write) = Pipe::new();
        let server_response = server_request.response(response_write).unwrap();
        _ = write_wrapped(
            server_response,
            |s| SplitAt::new(s, RESPONSE.len() / 2),
            RESPONSE,
        );

        let enc_response = response_read.sync_read_to_end();
        trace!("Encapsulated Response: {}", Hex(&enc_response));

        // The client receives a response.
        let client_response = client_request.response(&enc_response[..]).unwrap();
        let (response_data, _) = read_wrapped(client_response, Stutter::new);
        assert_eq!(response_data, RESPONSE);
        trace!("Response: {}", Hex(&response_data));
    }

    /// Check that a longer request can be read properly.
    /// This checks that any cleartext that doesn't fit in the output buffer
    /// is correctly buffered.
    #[test]
    fn long_request() {
        /// A longer request.
        const LONG_REQUEST: &[u8] = &[0u8; 1024];
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        trace!("Config: {}", Hex(&encoded_config)); // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request
            .write_all(LONG_REQUEST)
            .sync_resolve()
            .unwrap();
        client_request.close().sync_resolve().unwrap();
        trace!("Request: {}", Hex(LONG_REQUEST));
        let enc_request = request_read.sync_read_to_end();
        trace!("Encapsulated Request: {}", Hex(&enc_request)); // The server receives a request.
        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        assert_eq!(server_request.sync_read_to_end(), LONG_REQUEST);
    }

    /// Perform a request, returning the server and client response handles.
    fn exchange(
        config: KeyConfig,
    ) -> (
        super::ServerResponse<WriteHalf<Pipe>>,
        ReadHalf<Pipe>,
        super::ClientRequest<WriteHalf<Pipe>>,
    ) {
        let server = Server::new(config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();
        let enc_request = request_read.sync_read_to_end();

        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        assert_eq!(server_request.sync_read_to_end(), REQUEST);
        let (response_read, response_write) = Pipe::new();
        let server_response = server_request.response(response_write).unwrap();
        (server_response, response_read, client_request)
    }

    /// Test all the AEAD variants.
    /// ChaCha20-Poly1305 has a 32-byte response nonce, which is larger than
    /// the nonce for AES-128-GCM.
    #[test]
    fn all_aeads() {
        init();

        for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
            let config = KeyConfig::new(
                KEY_ID,
                Kem::X25519Sha256,
                vec![SymmetricSuite::new(Kdf::HkdfSha256, aead)],
            )
            .unwrap();
            let (mut server_response, mut response_read, client_request) = exchange(config);
            server_response.write_all(RESPONSE).sync_resolve().unwrap();
            server_response.close().sync_resolve().unwrap();
            let enc_response = response_read.sync_read_to_end();

            let mut client_response = client_request.response(&enc_response[..]).unwrap();
            assert_eq!(client_response.sync_read_to_end(), RESPONSE);
        }
    }

    #[test]
    fn xwing_sha384_aes256_chunks() {
        init();
        let Some(config) = crate::test::make_xwing_sha384_config() else {
            return;
        };
        let server = Server::new(config).unwrap();
        let encoded = server.config().encode().unwrap();
        let request_body = vec![42; MAX_CHUNK_PLAINTEXT * 2 + 1];
        let response_body = vec![24; MAX_CHUNK_PLAINTEXT * 2 + 1];

        let client = ClientRequest::from_encoded_config(&encoded).unwrap();
        let mut request = client.encapsulate_stream(Vec::new()).unwrap();
        request.write_all(&request_body).sync_resolve().unwrap();
        request.close().sync_resolve().unwrap();
        let ciphertext = request.writer.dst.clone();
        let mut server_request = server.clone().decapsulate_stream(&ciphertext[..]);
        let mut plaintext = Vec::new();
        server_request
            .read_to_end(&mut plaintext)
            .sync_resolve()
            .unwrap();
        assert_eq!(plaintext, request_body);

        let mut response = server_request.response(Vec::new()).unwrap();
        response.write_all(&response_body).sync_resolve().unwrap();
        response.close().sync_resolve().unwrap();
        let response_ciphertext = response.writer.dst;
        let mut client_response = request.response(&response_ciphertext[..]).unwrap();
        plaintext.clear();
        client_response
            .read_to_end(&mut plaintext)
            .sync_resolve()
            .unwrap();
        assert_eq!(plaintext, response_body);

        // Check both authentication failures and missing final chunks.
        for truncate in [false, true] {
            let mut damaged = ciphertext.clone();
            if truncate {
                damaged.pop();
            } else {
                *damaged.last_mut().unwrap() ^= 1;
            }
            plaintext.clear();
            assert!(
                server
                    .clone()
                    .decapsulate_stream(&damaged[..])
                    .read_to_end(&mut plaintext)
                    .sync_resolve()
                    .is_err()
            );

            let mut damaged = response_ciphertext.clone();
            if truncate {
                damaged.pop();
            } else {
                *damaged.last_mut().unwrap() ^= 1;
            }
            plaintext.clear();
            assert!(
                request
                    .response(&damaged[..])
                    .unwrap()
                    .read_to_end(&mut plaintext)
                    .sync_resolve()
                    .is_err()
            );
        }
    }

    /// Writing an empty buffer does not produce a chunk.
    #[test]
    fn empty_write() {
        init();
        let (mut server_response, mut response_read, client_request) = exchange(make_config());
        assert_eq!(server_response.write(&[]).sync_resolve().unwrap(), 0);
        server_response.write_all(b"one").sync_resolve().unwrap();
        assert_eq!(server_response.write(&[]).sync_resolve().unwrap(), 0);
        server_response.write_all(b"two").sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();
        let enc_response = response_read.sync_read_to_end();

        let mut client_response = client_request.response(&enc_response[..]).unwrap();
        assert_eq!(client_response.sync_read_to_end(), b"onetwo");
    }

    /// Build a response that includes a zero-length non-final chunk.
    fn empty_chunk_response() -> (Vec<u8>, super::ClientRequest<WriteHalf<Pipe>>) {
        let (mut server_response, mut response_read, client_request) = exchange(make_config());
        server_response.write_all(b"one").sync_resolve().unwrap();
        // Bypass the check in `poll_write` to produce an empty non-final chunk.
        let mut cx = noop_context();
        let mut writer = Pin::new(&mut server_response.writer).project();
        ChunkWriter::write_chunk(&mut writer, &mut cx, &[], false).unwrap();
        server_response.write_all(b"two").sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();
        (response_read.sync_read_to_end(), client_request)
    }

    /// A zero-length non-final chunk is rejected when reading directly
    /// into a large output buffer.
    #[test]
    fn empty_chunk_large_read() {
        init();
        let (enc_response, client_request) = empty_chunk_response();
        let mut client_response = client_request.response(&enc_response[..]).unwrap();
        let mut buf = [0; 1024];
        let n = client_response.read(&mut buf).sync_resolve().unwrap();
        assert_eq!(&buf[..n], b"one");
        for _ in 0..2 {
            let err = client_response.read(&mut buf).sync_resolve().unwrap_err();
            assert!(matches!(
                err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                Some(Error::EmptyChunk)
            ));
        }
    }

    /// A zero-length non-final chunk is rejected when reading through
    /// the internal buffer.
    #[test]
    fn empty_chunk_small_read() {
        init();
        let (enc_response, client_request) = empty_chunk_response();
        let mut client_response = client_request.response(&enc_response[..]).unwrap();
        let mut buf = [0; 1];
        let mut received = Vec::new();
        let err = loop {
            match client_response.read(&mut buf).sync_resolve() {
                Ok(0) => panic!("stream ended without error"),
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) => break e,
            }
        };
        assert_eq!(received, b"one");
        assert!(matches!(
            err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
            Some(Error::EmptyChunk)
        ));
        // Subsequent reads fail the same way.
        let err = client_response.read(&mut buf).sync_resolve().unwrap_err();
        assert!(matches!(
            err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
            Some(Error::EmptyChunk)
        ));
    }
    /// Read from `client_response` until an error, returning that error.
    fn read_until_error<S: AsyncRead + Unpin>(
        client_response: &mut super::ClientResponse<S>,
        buf: &mut [u8],
    ) -> IoError {
        loop {
            match client_response.read(buf).sync_resolve() {
                Ok(0) => panic!("stream ended without error"),
                Ok(_) => {}
                Err(e) => break e,
            }
        }
    }

    /// Check that zero-length chunks are treated as invalid.
    #[test]
    fn dos_zero_length() {
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();

        let mut writer = Pin::new(&mut client_request.writer).project();
        let mut cx = noop_context();

        // Write out a zero-length chunk before finalizing the request.
        let f = ChunkWriter::flush(&mut writer, &mut cx);
        assert!(f.is_ready());
        assert_eq!(writer.buf.as_slice(), []);
        ChunkWriter::write_chunk(&mut writer, &mut cx, &[], false).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();

        let mut buf = Vec::new();
        let mut server_request = server.decapsulate_stream(request_read);
        let fut = server_request.read_to_end(&mut buf);
        let err = pin!(fut).sync_resolve().unwrap_err();
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref().unwrap(),
            Error::EmptyChunk
        ));
    }

    /// Check that two errors are the same `Error`.
    fn assert_same_error(a: &IoError, b: &IoError) {
        let a = a.get_ref().and_then(|e| e.downcast_ref::<Error>()).unwrap();
        let b = b.get_ref().and_then(|e| e.downcast_ref::<Error>()).unwrap();
        assert_eq!(discriminant(a), discriminant(b));
    }

    /// After a chunk fails to decrypt, every subsequent read fails the same way.
    /// Test with both a small buffer, which uses the internal buffer,
    /// and with a large one, which decrypts directly into the output.
    #[test]
    fn corrupt_chunk_repeats_error() {
        init();
        for buf_len in [1, 4096] {
            let (mut server_response, mut response_read, client_request) = exchange(make_config());
            server_response
                .write_all(&[7; 1000])
                .sync_resolve()
                .unwrap();
            server_response.write_all(b"more").sync_resolve().unwrap();
            server_response.close().sync_resolve().unwrap();
            let mut enc_response = response_read.sync_read_to_end();
            // Corrupt a byte in the ciphertext of the first chunk.
            let mid = enc_response.len() / 2;
            enc_response[mid] ^= 1;

            let mut client_response = client_request.response(&enc_response[..]).unwrap();
            let mut buf = vec![0; buf_len];
            let first = read_until_error(&mut client_response, &mut buf);
            for _ in 0..2 {
                let again = client_response.read(&mut buf).sync_resolve().unwrap_err();
                assert_same_error(&first, &again);
            }
        }
    }

    /// Returns `ErrorKind::Interrupted` from the `at`th call to `poll_read`.
    #[pin_project]
    struct Interrupt<S> {
        #[pin]
        s: S,
        calls: usize,
        at: usize,
    }

    impl<S: AsyncRead> AsyncRead for Interrupt<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<IoResult<usize>> {
            let this = self.project();
            *this.calls += 1;
            if *this.calls == *this.at {
                Poll::Ready(Err(ErrorKind::Interrupted.into()))
            } else {
                this.s.poll_read(cx, buf)
            }
        }
    }

    /// An interrupted read from the source does not break the stream.
    #[test]
    fn interrupted_read_is_retried() {
        init();
        let (mut server_response, mut response_read, client_request) = exchange(make_config());
        server_response.write_all(RESPONSE).sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();
        let enc_response = response_read.sync_read_to_end();

        // The first call reads the response nonce, so interrupt the second,
        // which is the first read of chunk data.
        let src = Interrupt {
            s: &enc_response[..],
            calls: 0,
            at: 2,
        };
        let mut client_response = client_request.response(src).unwrap();
        let mut buf = [0; 4096];
        let mut received = Vec::new();
        let mut interrupted = false;
        loop {
            match client_response.read(&mut buf).sync_resolve() {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => interrupted = true,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(interrupted);
        assert_eq!(received, RESPONSE);
    }

    /// A request that uses a symmetric suite that is not in the server
    /// configuration is rejected, just as it is for a non-streamed request.
    #[test]
    fn request_mismatched_suite() {
        init();

        let (server, client) = make_mismatched();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();
        let enc_request = request_read.sync_read_to_end();

        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        let mut request = Vec::new();
        let err = server_request
            .read_to_end(&mut request)
            .sync_resolve()
            .unwrap_err();
        let err = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
        assert!(matches!(err, Some(Error::Unsupported)));
        assert_eq!(request, b"");
        let res = server_request.response(Vec::<u8>::new());
        assert!(matches!(res, Err(Error::NotReady)));
    }

    /// Check that a writer that stops accepting data produces an error.
    /// A `Cursor` over a fixed-size buffer returns `Ok(0)` once it is full.
    #[test]
    fn write_zero() {
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();

        // This has enough space for the header, but not for all of the first chunk.
        let mut space = [0; 64];
        let request_write = Cursor::new(&mut space[..]);
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        // The part of the chunk that doesn't fit is buffered, so this succeeds.
        client_request.write_all(REQUEST).sync_resolve().unwrap();

        // After that, nothing more can be written out.
        let err = client_request.flush().sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
        let err = client_request.write(REQUEST).sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
        let err = client_request.close().sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
    }

    /// Generate a request that contains only a final chunk containing `data`.
    fn final_chunk_with_data(data: &[u8]) -> (Server, Vec<u8>) {
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();

        // Put the content in the final chunk, which `close()` never does.
        let mut writer = Pin::new(&mut client_request.writer).project();
        let mut cx = noop_context();
        assert!(ChunkWriter::flush(&mut writer, &mut cx).is_ready());
        ChunkWriter::write_chunk(&mut writer, &mut cx, data, true).unwrap();
        *writer.closed = true;
        client_request.close().sync_resolve().unwrap();
        let enc_request = request_read.sync_read_to_end();

        (server, enc_request)
    }

    /// A full final chunk is not accepted when followed by additional data.
    #[test]
    fn full_final_chunk_plus_overflow() {
        const CONTENT: &[u8] = &[0u8; MAX_CHUNK_PLAINTEXT];
        let (server, mut enc_request) = final_chunk_with_data(CONTENT);

        // Decapsulating the final chunk works fine.
        let mut req = server.clone().decapsulate_stream(&enc_request[..]);
        assert_eq!(req.sync_read_to_end(), CONTENT);

        // The same message with a single extra byte is rejected, every time it is read.
        enc_request.push(0);
        let mut req = server.decapsulate_stream(&enc_request[..]);
        let mut buf = Vec::new();
        for _ in 0..2 {
            let err = req.read_to_end(&mut buf).sync_resolve().unwrap_err();
            assert!(matches!(
                err.get_ref().unwrap().downcast_ref().unwrap(),
                Error::ChunkTooLarge
            ));
        }
    }

    /// An oversized final chunk is rejected.
    #[test]
    fn oversized_final_chunk() {
        const CONTENT: &[u8] = &[0u8; MAX_CHUNK_PLAINTEXT + 1];
        let (server, enc_request) = final_chunk_with_data(CONTENT);

        let mut req = server.decapsulate_stream(&enc_request[..]);
        let mut buf = Vec::new();
        let err = req.read_to_end(&mut buf).sync_resolve().unwrap_err();
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref().unwrap(),
            Error::ChunkTooLarge
        ));
    }

    /// Check that a request with a chunk removed keeps failing,
    /// even if it is read again after the error.
    #[test]
    fn removed_request_chunk() {
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();
        let mut enc_request = request_read.sync_read_to_end();

        // Remove the second chunk: a length byte, the content, and a 16-byte tag.
        // This follows the request header and the first chunk.
        let header_len = 7 + KEM.n_enc();
        let chunk_len = 1 + REQUEST.len() + SYMMETRIC[0].aead().n_t();
        assert_eq!(
            enc_request.len(),
            header_len + 2 * chunk_len + 1 + SYMMETRIC[0].aead().n_t()
        );
        enc_request.drain(header_len + chunk_len..header_len + 2 * chunk_len);

        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        let mut buf = [0; 64];
        let len = server_request.read(&mut buf).sync_resolve().unwrap();
        assert_eq!(&buf[..len], REQUEST);
        assert!(server_request.read(&mut buf).sync_resolve().is_err());
        assert!(server_request.read(&mut buf).sync_resolve().is_err());
    }

    /// Check that a response with a chunk removed keeps failing,
    /// even if it is read again after the error.
    #[test]
    fn removed_response_chunk() {
        init();
        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();
        let enc_request = request_read.sync_read_to_end();

        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        assert_eq!(server_request.sync_read_to_end(), REQUEST);

        // The server sends two chunks, then the final chunk.
        let (mut response_read, response_write) = Pipe::new();
        let mut server_response = server_request.response(response_write).unwrap();
        server_response.write_all(RESPONSE).sync_resolve().unwrap();
        server_response.write_all(RESPONSE).sync_resolve().unwrap();
        server_response.close().sync_resolve().unwrap();
        let mut enc_response = response_read.sync_read_to_end();

        // Remove the second chunk: a length byte, the content, and a 16-byte tag.
        // This follows the 16-byte response nonce and the first chunk.
        let header_len = max(SYMMETRIC[0].aead().n_n(), SYMMETRIC[0].aead().n_k());
        let chunk_len = 1 + RESPONSE.len() + SYMMETRIC[0].aead().n_t();
        assert_eq!(
            enc_response.len(),
            header_len + 2 * chunk_len + 1 + SYMMETRIC[0].aead().n_t()
        );
        enc_response.drain(header_len + chunk_len..header_len + 2 * chunk_len);

        // The first chunk is released, but all subsequent reads fail.
        let mut client_response = client_request.response(&enc_response[..]).unwrap();
        let mut buf = [0; 64];
        let len = client_response.read(&mut buf).sync_resolve().unwrap();
        assert_eq!(&buf[..len], RESPONSE);
        assert!(client_response.read(&mut buf).sync_resolve().is_err());
        assert!(client_response.read(&mut buf).sync_resolve().is_err());
    }

    /// A writer that always fails, as though the connection was lost.
    struct Broken;

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<IoResult<usize>> {
            Poll::Ready(Err(IoError::from(ErrorKind::BrokenPipe)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Check that errors from the underlying writer are reported,
    /// no matter which operation encounters them.
    fn assert_broken<W: AsyncWrite + Unpin>(mut w: W) {
        let err = w.write(REQUEST).sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        let err = w.flush().sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        let err = w.close().sync_resolve().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    }

    /// A request always starts with the header buffered,
    /// so a failure to write that needs to produce an error.
    #[test]
    fn request_write_error() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let client_request = client.encapsulate_stream(Broken).unwrap();
        assert_broken(client_request);
    }

    /// A response always starts with the nonce buffered,
    /// so a failure to write that needs to produce an error.
    #[test]
    fn response_write_error() {
        init();

        let server_config = make_config();
        let server = Server::new(server_config).unwrap();
        let encoded_config = server.config().encode().unwrap();

        // The client sends a request.
        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (mut request_read, request_write) = Pipe::new();
        let mut client_request = client.encapsulate_stream(request_write).unwrap();
        client_request.write_all(REQUEST).sync_resolve().unwrap();
        client_request.close().sync_resolve().unwrap();
        let enc_request = request_read.sync_read_to_end();

        // The server receives a request.
        let mut server_request = server.decapsulate_stream(&enc_request[..]);
        assert_eq!(server_request.sync_read_to_end(), REQUEST);

        // The server fails to send a response.
        let server_response = server_request.response(Broken).unwrap();
        assert_broken(server_response);
    }
}
