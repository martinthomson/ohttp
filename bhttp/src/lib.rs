#![deny(warnings, clippy::pedantic)]
#![allow(clippy::missing_errors_doc)] // Too lazy to document these.

#[cfg(feature = "http")]
use std::collections::HashSet;
use std::{
    borrow::BorrowMut,
    io,
    ops::{Deref, DerefMut},
};

#[cfg(feature = "http")]
use url::Url;

mod err;
mod parse;
mod rw;
#[cfg(feature = "stream")]
pub mod stream;

pub use err::Error;
use err::Res;
use parse::{COLON, COMMA, trim_ows};
#[cfg(feature = "http")]
use parse::{
    CR, SEMICOLON, SLASH, SP, downcase, index_of, is_ows, read_bytes, read_line, split_at,
};
use rw::{read_varint, read_vec, write_len, write_varint, write_vec};

use crate::parse::{is_valid_control, is_valid_name, is_valid_value};

#[cfg(feature = "http")]
const CONTENT_LENGTH: &[u8] = b"content-length";
const COOKIE: &[u8] = b"cookie";
#[cfg(feature = "http")]
const HOST: &[u8] = b"host";
const TRANSFER_ENCODING: &[u8] = b"transfer-encoding";
const CHUNKED: &[u8] = b"chunked";
/// The asterisk-form of request-target, used for a server-wide OPTIONS request.
#[cfg(feature = "http")]
const ASTERISK: &[u8] = b"*";

/// An HTTP status code.
#[derive(Clone, Copy, Debug)]
pub struct StatusCode(u16);

impl StatusCode {
    pub const OK: Self = StatusCode(200);

    #[must_use]
    pub fn informational(self) -> bool {
        matches!(self.0, 100..=199)
    }

    #[must_use]
    pub fn code(self) -> u16 {
        self.0
    }

    /// HTTP 204 and 304 status codes mean no response body.
    #[must_use]
    #[cfg(feature = "http")]
    fn has_no_body(self) -> bool {
        self.0 == 204 || self.0 == 304
    }
}

impl TryFrom<u64> for StatusCode {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_from(u16::try_from(value).map_err(|_| Error::InvalidStatus)?)
    }
}

impl TryFrom<u16> for StatusCode {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if matches!(value, 100..=599) {
            Ok(Self(value))
        } else {
            Err(Error::InvalidStatus)
        }
    }
}

impl From<StatusCode> for u16 {
    fn from(value: StatusCode) -> Self {
        value.code()
    }
}

#[cfg(test)]
impl<T> PartialEq<T> for StatusCode
where
    Self: TryFrom<T>,
    T: Copy,
{
    fn eq(&self, other: &T) -> bool {
        StatusCode::try_from(*other).is_ok_and(|o| o.0 == self.0)
    }
}

#[cfg(not(test))]
impl PartialEq<StatusCode> for StatusCode {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for StatusCode {}

pub trait ReadSeek: io::BufRead + io::Seek {}
impl<T> ReadSeek for io::Cursor<T> where T: AsRef<[u8]> {}
impl<T> ReadSeek for io::BufReader<T> where T: io::Read + io::Seek {}

/// The encoding mode of a binary HTTP message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    KnownLength,
    IndeterminateLength,
}

impl Mode {
    fn request_code(self) -> u8 {
        match self {
            Mode::KnownLength => 0,
            Mode::IndeterminateLength => 2,
        }
    }

    fn response_code(self) -> u8 {
        match self {
            Mode::KnownLength => 1,
            Mode::IndeterminateLength => 3,
        }
    }
}

impl TryFrom<u64> for Mode {
    type Error = Error;
    fn try_from(t: u64) -> Result<Self, Self::Error> {
        match t {
            0 | 1 => Ok(Self::KnownLength),
            2 | 3 => Ok(Self::IndeterminateLength),
            _ => Err(Error::InvalidMode),
        }
    }
}

/// What each field adds to the size of a field section, on top of its name and value.
/// This is the same allowance that HTTP/2 and HTTP/3 make; see
/// [Section 4.2.2 of RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114#section-4.2.2).
#[cfg(feature = "stream")]
const FIELD_OVERHEAD: usize = 32;

/// A single HTTP field.
pub struct Field {
    /// The name of a field. Never empty.
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Field {
    /// Create a new field.
    ///
    /// # Panics
    /// When `name` is empty.
    #[must_use]
    pub fn new(name: Vec<u8>, value: Vec<u8>) -> Self {
        assert!(!name.is_empty(), "field name is empty");
        Self { name, value }
    }

    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The size of this field, for the purposes of limiting the size of a field section.
    /// This is the length of the name and value, plus `FIELD_OVERHEAD`.
    #[cfg(feature = "stream")]
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + FIELD_OVERHEAD
    }

    #[cfg(feature = "http")]
    pub fn write_http(&self, w: &mut impl io::Write) -> Res<()> {
        w.write_all(&self.name)?;
        w.write_all(b": ")?;
        w.write_all(&self.value)?;
        w.write_all(b"\r\n")?;
        Ok(())
    }

    pub fn write_bhttp(&self, w: &mut impl io::Write) -> Res<()> {
        write_vec(&self.name, w)?;
        write_vec(&self.value, w)?;
        Ok(())
    }

    /// Whether this field determines the framing of an HTTP/1.1 message.
    /// Names are compared without regard to case because, unlike a name
    /// that is read from HTTP/1.1, a name from BHTTP might not be lowercase.
    #[cfg(feature = "http")]
    fn is_framing(&self) -> bool {
        self.name.eq_ignore_ascii_case(CONTENT_LENGTH)
            || self.name.eq_ignore_ascii_case(TRANSFER_ENCODING)
    }

    #[cfg(feature = "http")]
    pub fn obs_fold(&mut self, extra: &[u8]) {
        self.value.push(SP);
        self.value.extend(trim_ows(extra));
    }
}

#[cfg(test)]
impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(
            f,
            "{n}: {v}",
            n = String::from_utf8_lossy(&self.name),
            v = String::from_utf8_lossy(&self.value),
        )
    }
}

/// A field section (headers or trailers).
#[derive(Default)]
pub struct FieldSection(Vec<Field>);

impl FieldSection {
    /// A `Connection` field lists fields to be removed at an intermediary.
    #[cfg(feature = "http")]
    const CONNECTION: &[u8] = b"connection";

    /// A `Proxy-Connection` field, like `Connection`.
    #[cfg(feature = "http")]
    const PROXY_CONNECTION: &[u8] = b"proxy-connection";

    /// A list of fields that should be removed.
    #[cfg(feature = "http")]
    const CONNECTION_SPECIFIC: &[&[u8]] = &[
        Self::CONNECTION,
        b"keep-alive",
        Self::PROXY_CONNECTION,
        b"te",
        b"transfer-encoding",
        b"upgrade",
    ];

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Gets the value from the first instance of the field.
    #[must_use]
    pub fn get(&self, n: &[u8]) -> Option<&[u8]> {
        self.get_all(n).next()
    }

    /// Gets all of the values of the named field.
    pub fn get_all<'a, 'b>(&'a self, n: &'b [u8]) -> impl Iterator<Item = &'a [u8]> + 'b
    where
        'a: 'b,
    {
        self.0.iter().filter_map(move |f| {
            if &f.name[..] == n {
                Some(&f.value[..])
            } else {
                None
            }
        })
    }

    /// Add a field.
    ///
    /// # Panics
    /// When `name` is empty.
    pub fn put(&mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.0.push(Field::new(name.into(), value.into()));
    }

    pub fn iter(&self) -> impl Iterator<Item = &Field> {
        self.0.iter()
    }

    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.0
    }

    /// Get the value of the Host field, if present.
    /// This matches the field name case-insensitively.
    ///
    /// # Errors
    /// `Error::InvalidField` if there is more than one Host field
    /// (RFC 9112, Section 3.2).
    #[cfg(feature = "http")]
    fn host(&self) -> Res<Option<&[u8]>> {
        let mut hosts = self
            .0
            .iter()
            .filter(|f| f.name.eq_ignore_ascii_case(HOST))
            .map(|f| &f.value[..]);
        let host = hosts.next();
        if hosts.next().is_some() {
            return Err(Error::InvalidField);
        }
        Ok(host)
    }

    /// Get the content length from the Content-Length field, if present.
    ///
    /// # Errors
    /// `Error::InvalidField` if there is more than one Content-Length field
    /// or if the value is not `1*DIGIT` (RFC 9112, Section 6.3).
    #[cfg(feature = "http")]
    fn content_length(&self) -> Res<Option<usize>> {
        let mut lengths = self.get_all(CONTENT_LENGTH);
        let Some(len) = lengths.next() else {
            return Ok(None);
        };
        if lengths.next().is_some() || len.is_empty() || !len.iter().all(u8::is_ascii_digit) {
            return Err(Error::InvalidField);
        }
        Ok(Some(std::str::from_utf8(len)?.parse::<usize>()?))
    }

    #[must_use]
    pub fn is_chunked(&self) -> bool {
        // Look at the last symbol in the last Transfer-Encoding field.
        // This is very primitive decoding; structured field this is not.
        if let Some(te) = self.get_all(TRANSFER_ENCODING).last() {
            let coding = te.rsplit(|&c| c == COMMA).next().map_or(te, trim_ows);
            coding.eq_ignore_ascii_case(CHUNKED)
        } else {
            false
        }
    }

    /// As required by the HTTP specification, remove the Connection header
    /// field, everything it refers to, and a few extra fields.
    #[cfg(feature = "http")]
    fn strip_connection_headers(&mut self) {
        let mut listed = HashSet::new();
        let mut track = |n| {
            let mut name = Vec::from(trim_ows(n));
            downcase(&mut name);
            listed.insert(name);
        };

        for f in self
            .0
            .iter()
            .filter(|f| f.name() == Self::CONNECTION || f.name == Self::PROXY_CONNECTION)
        {
            let mut v = f.value();
            while let Some(i) = index_of(COMMA, v) {
                track(&v[..i]);
                v = &v[i + 1..];
            }
            track(v);
        }

        self.0.retain(|f| {
            !Self::CONNECTION_SPECIFIC.contains(&f.name()) && !listed.contains(f.name())
        });
    }

    #[cfg(feature = "http")]
    fn parse_line(fields: &mut Vec<Field>, line: Vec<u8>) -> Res<()> {
        // obs-fold is helpful in specs, so support it here too
        let f = if is_ows(line[0]) {
            let mut e = fields.pop().ok_or(Error::ObsFold)?;
            e.obs_fold(&line);
            e
        } else if let Some((mut name, v)) = split_at(COLON, line) {
            if name.is_empty() {
                return Err(Error::EmptyFieldName);
            }
            // The name is not trimmed: whitespace before the colon makes the
            // field line invalid; see RFC 9112, Section 5.1.
            downcase(&mut name);
            Field::new(name, Vec::from(trim_ows(&v)))
        } else {
            return Err(Error::Missing(COLON));
        };
        if !is_valid_name(f.name(), false) || !is_valid_value(f.value()) {
            return Err(Error::InvalidField);
        }
        fields.push(f);
        Ok(())
    }

    #[cfg(feature = "http")]
    pub fn read_http<T, R>(r: &mut T) -> Res<Self>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let mut fields = Vec::new();
        loop {
            let line = read_line(r)?;
            if line.is_empty() {
                return Ok(Self(fields));
            }
            Self::parse_line(&mut fields, line)?;
        }
    }

    fn read_bhttp_fields<T, R>(mode: Mode, r: &mut T, mut allow_pseudo: bool) -> Res<Vec<Field>>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let r = r.borrow_mut();
        let mut fields = Vec::new();
        let mut cookie_index: Option<usize> = None;
        loop {
            if let Some(n) = read_vec(r)? {
                if n.is_empty() {
                    if mode == Mode::IndeterminateLength {
                        return Ok(fields);
                    }
                    return Err(Error::Truncated);
                }
                let mut v = read_vec(r)?.ok_or(Error::Truncated)?;
                if !is_valid_name(&n, allow_pseudo) || !is_valid_value(&v) {
                    return Err(Error::InvalidField);
                }
                if n[0] != COLON {
                    allow_pseudo = false;
                }
                if n == COOKIE {
                    if let Some(i) = &cookie_index {
                        if !v.is_empty() {
                            fields[*i].value.extend_from_slice(b"; ");
                            fields[*i].value.append(&mut v);
                        }
                        continue;
                    }
                    cookie_index = Some(fields.len());
                }
                fields.push(Field::new(n, v));
            } else if fields.is_empty() || mode == Mode::KnownLength {
                return Ok(fields);
            } else {
                return Err(Error::Truncated);
            }
        }
    }

    pub fn read_bhttp<T, R>(mode: Mode, r: &mut T) -> Res<Self>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let fields = if mode == Mode::KnownLength {
            if let Some(buf) = read_vec(r)? {
                let mut c = io::Cursor::new(&buf[..]);
                Self::read_bhttp_fields(mode, &mut c, true)?
            } else {
                Vec::new()
            }
        } else {
            Self::read_bhttp_fields(mode, r, true)?
        };
        Ok(Self(fields))
    }

    fn write_bhttp_headers(&self, w: &mut impl io::Write) -> Res<()> {
        for f in &self.0 {
            f.write_bhttp(w)?;
        }
        Ok(())
    }

    pub fn write_bhttp(&self, mode: Mode, w: &mut impl io::Write) -> Res<()> {
        if mode == Mode::KnownLength {
            let mut buf = Vec::new();
            self.write_bhttp_headers(&mut buf)?;
            write_vec(&buf, w)?;
        } else {
            self.write_bhttp_headers(w)?;
            write_len(0, w)?;
        }
        Ok(())
    }

    /// Write the fields of an HTTP/1.1 message, including all fields,
    /// including those that might affect framing.
    #[cfg(feature = "http")]
    pub fn write_http(&self, w: &mut impl io::Write) -> Res<()> {
        for f in self.fields() {
            f.write_http(w)?;
        }
        w.write_all(b"\r\n")?;
        Ok(())
    }

    /// Write the fields of an HTTP/1.1 message, excluding any field that
    /// determines the framing of the message or connection-specific fields
    /// (`Connection`, `Proxy-Connection`, `Keep-Alive`, `TE` and `Upgrade`).
    /// `Message::write_http()` writes out framing and these fields would
    /// cause issues, especially when the messages from an untrusted source.
    #[cfg(feature = "http")]
    pub fn write_http_safe(&self, w: &mut impl io::Write) -> Res<()> {
        let keep = |f: &&Field| {
            !f.is_framing()
                && !f.name.eq_ignore_ascii_case(HOST)
                && !Self::CONNECTION_SPECIFIC
                    .iter()
                    .any(|n| f.name.eq_ignore_ascii_case(n))
        };

        for f in self.0.iter().filter(keep) {
            f.write_http(w)?;
        }
        w.write_all(b"\r\n")?;
        Ok(())
    }
}

#[cfg(test)]
impl std::fmt::Debug for FieldSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        for fv in self.fields() {
            fv.fmt(f)?;
        }
        Ok(())
    }
}

/// Control data for an HTTP message, either request or response.
pub enum ControlData {
    Request {
        method: Vec<u8>,
        scheme: Vec<u8>,
        authority: Vec<u8>,
        path: Vec<u8>,
    },
    Response(StatusCode),
}

impl ControlData {
    #[must_use]
    pub fn is_request(&self) -> bool {
        matches!(self, Self::Request { .. })
    }

    #[must_use]
    pub fn method(&self) -> Option<&[u8]> {
        if let Self::Request { method, .. } = self {
            Some(method)
        } else {
            None
        }
    }

    #[must_use]
    pub fn scheme(&self) -> Option<&[u8]> {
        if let Self::Request { scheme, .. } = self {
            Some(scheme)
        } else {
            None
        }
    }

    #[must_use]
    pub fn authority(&self) -> Option<&[u8]> {
        if let Self::Request { authority, .. } = self {
            if authority.is_empty() {
                None
            } else {
                Some(authority)
            }
        } else {
            None
        }
    }

    #[must_use]
    pub fn path(&self) -> Option<&[u8]> {
        if let Self::Request { path, .. } = self {
            if path.is_empty() { None } else { Some(path) }
        } else {
            None
        }
    }

    #[must_use]
    pub fn status(&self) -> Option<StatusCode> {
        if let Self::Response(code) = self {
            Some(*code)
        } else {
            None
        }
    }

    /// Remove any userinfo from an authority, leaving `host[:port]`.
    /// RFC 9110, Section 4.2.4 forbids sending userinfo in http(s) URIs.
    /// A host cannot contain '@', so everything up to the last '@' is userinfo.
    #[cfg(feature = "http")]
    fn strip_userinfo(authority: &[u8]) -> &[u8] {
        authority.rsplit(|b| *b == b'@').next().unwrap_or(authority)
    }

    /// Extract the normalized authority (host and non-default port) from a URL.
    /// Any userinfo is discarded.
    #[cfg(feature = "http")]
    fn url_authority(url: &Url) -> String {
        url.host_str().map_or_else(String::new, |host| {
            let mut authority = String::from(host);
            if let Some(port) = url.port() {
                authority.push(':');
                authority.push_str(&port.to_string());
            }
            authority
        })
    }

    /// Validate the value of a Host field and return it in normalized form,
    /// as it would appear if it were part of an absolute-form request target.
    ///
    /// The value must be `uri-host [ ":" port ]` (RFC 9110, Section 7.2).
    /// Userinfo, paths, queries, fragments, and whitespace are rejected,
    /// so that the authority can't be made to differ from the Host field
    /// when the request is written out.
    #[cfg(feature = "http")]
    fn parse_host(scheme: &[u8], host: &[u8]) -> Res<Vec<u8>> {
        // Characters from RFC 3986 `IP-literal`, `IPv4address`, and `reg-name`,
        // plus ':' for the port.  Notably, this excludes '/', '?', '#', '@', and SP.
        let valid = |b: &u8| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:[]".contains(b);
        if host.is_empty() || !host.iter().all(valid) {
            return Err(Error::InvalidField);
        }
        let scheme = std::str::from_utf8(scheme).map_err(|_| Error::InvalidField)?;
        // `valid` ensures that this is ASCII.
        let host = std::str::from_utf8(host).map_err(|_| Error::InvalidField)?;
        let parsed = Url::parse(&format!("{scheme}://{host}/"))?;
        let authority = Self::url_authority(&parsed);
        if authority.is_empty() {
            return Err(Error::InvalidField);
        }
        Ok(authority.into_bytes())
    }

    #[cfg(feature = "http")]
    pub fn read_http(line: Vec<u8>) -> Res<Self> {
        //  request-line = method SP request-target SP HTTP-version
        //  status-line = HTTP-version SP status-code SP [reason-phrase]
        let (a, r) = split_at(SP, line).ok_or(Error::Missing(SP))?;
        let (b, _) = split_at(SP, r).ok_or(Error::Missing(SP))?;
        if index_of(SLASH, &a).is_some() {
            // Probably a response, so treat it as such.
            let status_str = String::from_utf8(b)?;
            let code = StatusCode::try_from(status_str.parse::<u64>()?)?;
            Ok(Self::Response(code))
        } else if index_of(COLON, &b).is_some() {
            // Now try to parse the URL.
            let url_str = String::from_utf8(b)?;
            let parsed = Url::parse(&url_str)?;
            let authority = Self::url_authority(&parsed);
            let mut path = String::from(parsed.path());
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            Ok(Self::Request {
                method: a,
                scheme: Vec::from(parsed.scheme().as_bytes()),
                authority: Vec::from(authority.as_bytes()),
                path: Vec::from(path.as_bytes()),
            })
        } else {
            if a == b"CONNECT" {
                return Err(Error::ConnectUnsupported);
            }
            Ok(Self::Request {
                method: a,
                scheme: Vec::from(&b"https"[..]),
                authority: Vec::new(),
                path: b,
            })
        }
    }

    pub fn read_bhttp<T, R>(request: bool, r: &mut T) -> Res<Self>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let v = if request {
            let method = read_vec(r)?.ok_or(Error::Truncated)?;
            let scheme = read_vec(r)?.ok_or(Error::Truncated)?;
            let authority = read_vec(r)?.ok_or(Error::Truncated)?;
            let path = read_vec(r)?.ok_or(Error::Truncated)?;
            if !is_valid_control(&method, &scheme, &authority, &path) {
                return Err(Error::InvalidField);
            }
            Self::Request {
                method,
                scheme,
                authority,
                path,
            }
        } else {
            Self::Response(StatusCode::try_from(
                read_varint(r)?.ok_or(Error::Truncated)?,
            )?)
        };
        Ok(v)
    }

    /// If this is an informational response.
    #[must_use]
    fn informational(&self) -> Option<StatusCode> {
        match self {
            Self::Response(v) if v.informational() => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    fn code(&self, mode: Mode) -> u8 {
        if self.is_request() {
            mode.request_code()
        } else {
            mode.response_code()
        }
    }

    pub fn write_bhttp(&self, w: &mut impl io::Write) -> Res<()> {
        match self {
            Self::Request {
                method,
                scheme,
                authority,
                path,
            } => {
                write_vec(method, w)?;
                write_vec(scheme, w)?;
                write_vec(authority, w)?;
                write_vec(path, w)?;
            }
            Self::Response(status) => write_varint(status.code(), w)?,
        }
        Ok(())
    }

    #[cfg(feature = "http")]
    pub fn write_http(&self, w: &mut impl io::Write) -> Res<()> {
        match self {
            Self::Request {
                method,
                scheme,
                authority,
                path,
            } => {
                w.write_all(method)?;
                w.write_all(b" ")?;
                // The asterisk-form of request-target is just "*"
                // (RFC 9112, Section 3.2.4); the authority goes in the
                // Host field that `Message::write_http` writes.
                if !authority.is_empty() && path != ASTERISK {
                    w.write_all(scheme)?;
                    w.write_all(b"://")?;
                    w.write_all(Self::strip_userinfo(authority))?;
                }
                w.write_all(path)?;
                w.write_all(b" HTTP/1.1\r\n")?;
            }
            Self::Response(status) => {
                let buf = format!("HTTP/1.1 {} Reason\r\n", status.code());
                w.write_all(buf.as_bytes())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl<M, S, A, P> PartialEq<(M, S, A, P)> for ControlData
where
    M: AsRef<[u8]>,
    S: AsRef<[u8]>,
    A: AsRef<[u8]>,
    P: AsRef<[u8]>,
{
    fn eq(&self, other: &(M, S, A, P)) -> bool {
        match self {
            Self::Request {
                method,
                scheme,
                authority,
                path,
            } => {
                method == other.0.as_ref()
                    && scheme == other.1.as_ref()
                    && authority == other.2.as_ref()
                    && path == other.3.as_ref()
            }
            Self::Response(_) => false,
        }
    }
}

#[cfg(test)]
impl<T> PartialEq<T> for ControlData
where
    StatusCode: TryFrom<T>,
    T: Copy,
{
    fn eq(&self, other: &T) -> bool {
        match self {
            Self::Request { .. } => false,
            Self::Response(code) => code == other,
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for ControlData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        match self {
            Self::Request {
                method,
                scheme,
                authority,
                path,
            } => write!(
                f,
                "{m} {s}://{a}{p}",
                m = String::from_utf8_lossy(method),
                s = String::from_utf8_lossy(scheme),
                a = String::from_utf8_lossy(authority),
                p = String::from_utf8_lossy(path),
            ),
            Self::Response(code) => write!(f, "{code:?}"),
        }
    }
}

/// An informational status code and the associated header fields.
pub struct InformationalResponse {
    status: StatusCode,
    fields: FieldSection,
}

impl InformationalResponse {
    #[must_use]
    pub fn new(status: StatusCode, fields: FieldSection) -> Self {
        Self { status, fields }
    }

    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn fields(&self) -> &FieldSection {
        &self.fields
    }

    fn write_bhttp(&self, mode: Mode, w: &mut impl io::Write) -> Res<()> {
        write_varint(self.status.code(), w)?;
        self.fields.write_bhttp(mode, w)?;
        Ok(())
    }
}

impl Deref for InformationalResponse {
    type Target = FieldSection;

    fn deref(&self) -> &Self::Target {
        &self.fields
    }
}

impl DerefMut for InformationalResponse {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.fields
    }
}

/// A header block, including control data and headers.
pub struct Header {
    control: ControlData,
    fields: FieldSection,
}

impl Header {
    #[must_use]
    pub fn control(&self) -> &ControlData {
        &self.control
    }
}

impl From<ControlData> for Header {
    fn from(control: ControlData) -> Self {
        Self {
            control,
            fields: FieldSection::default(),
        }
    }
}

impl From<(ControlData, FieldSection)> for Header {
    fn from((control, fields): (ControlData, FieldSection)) -> Self {
        Self { control, fields }
    }
}

impl std::ops::Deref for Header {
    type Target = FieldSection;
    fn deref(&self) -> &Self::Target {
        &self.fields
    }
}

impl std::ops::DerefMut for Header {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.fields
    }
}

#[cfg(test)]
impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        self.control.fmt(f)?;
        self.fields.fmt(f)
    }
}

/// An HTTP message, either request or response,
/// including any optional informational responses on a response.
pub struct Message {
    informational: Vec<InformationalResponse>,
    header: Header,
    content: Vec<u8>,
    trailer: FieldSection,
}

impl Message {
    /// Construct a minimal request message.
    #[must_use]
    pub fn request(method: Vec<u8>, scheme: Vec<u8>, authority: Vec<u8>, path: Vec<u8>) -> Self {
        Self {
            informational: Vec::new(),
            header: Header::from(ControlData::Request {
                method,
                scheme,
                authority,
                path,
            }),
            content: Vec::new(),
            trailer: FieldSection::default(),
        }
    }

    /// Construct a minimal response message.
    ///
    /// # Panics
    /// If `status` is informational (1xx),
    /// as that cannot be the final status code of a response.
    #[must_use]
    pub fn response(status: StatusCode) -> Self {
        assert!(
            !status.informational(),
            "informational status cannot be the final status of a response"
        );
        Self {
            informational: Vec::new(),
            header: Header::from(ControlData::Response(status)),
            content: Vec::new(),
            trailer: FieldSection::default(),
        }
    }

    /// Set a header field value.
    ///
    /// # Panics
    /// When `name` is empty.
    pub fn put_header(&mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.header.put(name, value);
    }

    /// Set a trailer field value.
    ///
    /// # Panics
    /// When `name` is empty.
    pub fn put_trailer(&mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.trailer.put(name, value);
    }

    /// Extend the content of the message with the given bytes.
    pub fn write_content(&mut self, d: impl AsRef<[u8]>) {
        self.content.extend_from_slice(d.as_ref());
    }

    /// Replace the message content with an owned buffer.
    pub fn set_content(&mut self, content: Vec<u8>) {
        self.content = content;
    }

    /// Access informational status responses.
    #[must_use]
    pub fn informational(&self) -> &[InformationalResponse] {
        &self.informational
    }

    /// Access control data.
    #[must_use]
    pub fn control(&self) -> &ControlData {
        self.header.control()
    }

    /// Get the header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Get the content of the message.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Get the trailer fields.
    #[must_use]
    pub fn trailer(&self) -> &FieldSection {
        &self.trailer
    }

    #[cfg(feature = "http")]
    fn read_chunked<T, R>(r: &mut T) -> Res<Vec<u8>>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let mut content = Vec::new();
        loop {
            let mut line = read_line(r)?;
            if let Some(i) = index_of(SEMICOLON, &line) {
                std::mem::drop(line.split_off(i));
            }
            let count_str = String::from_utf8(line)?;
            let count = usize::from_str_radix(&count_str, 16)?;
            if count == 0 {
                return Ok(content);
            }
            let mut buf = read_bytes(r, count)?;
            if !read_line(r)?.is_empty() {
                return Err(Error::Missing(CR));
            }
            content.append(&mut buf);
        }
    }

    /// Populate the authority from the Host field, as needed.
    #[cfg(feature = "http")]
    fn update_authority(control: &mut ControlData, hfields: &FieldSection) -> Res<()> {
        let ControlData::Request {
            ref scheme,
            ref mut authority,
            ..
        } = *control
        else {
            return Ok(());
        };
        let Some(host) = hfields.host()? else {
            return if authority.is_empty() {
                Err(Error::MissingHost)
            } else {
                Ok(())
            };
        };
        let host = ControlData::parse_host(scheme, host)?;
        if authority.is_empty() {
            *authority = host;
        } else if host != *authority {
            return Err(Error::InvalidField);
        }
        Ok(())
    }

    /// Read an HTTP/1.1 message.
    #[cfg(feature = "http")]
    pub fn read_http<T, R>(r: &mut T) -> Res<Self>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let line = read_line(r)?;
        let mut control = ControlData::read_http(line)?;
        let mut informational = Vec::new();
        while let Some(status) = control.informational() {
            let fields = FieldSection::read_http(r)?;
            informational.push(InformationalResponse::new(status, fields));
            let line = read_line(r)?;
            control = ControlData::read_http(line)?;
        }

        let mut hfields = FieldSection::read_http(r)?;
        Self::update_authority(&mut control, &hfields)?;

        let (content, trailer) = if control.status().is_some_and(StatusCode::has_no_body) {
            // 204 and 304 have no body, no matter what Content-Length says.
            // Unfortunately, we can't do the same for responses to HEAD.
            (Vec::new(), FieldSection::default())
        } else if hfields.is_chunked() {
            let content = Self::read_chunked(r)?;
            let trailer = FieldSection::read_http(r)?;
            (content, trailer)
        } else {
            let mut content = Vec::new();
            if let Some(cl) = hfields.content_length()? {
                content = read_bytes(r, cl)?;
            } else {
                // Note that for a request, the spec states that the content is
                // empty, but this just reads all input like for a response.
                r.borrow_mut().read_to_end(&mut content)?;
            }
            (content, FieldSection::default())
        };

        hfields.strip_connection_headers();
        Ok(Self {
            informational,
            header: Header::from((control, hfields)),
            content,
            trailer,
        })
    }

    #[cfg(feature = "http")]
    fn write_host(&self, w: &mut impl io::Write) -> Res<()> {
        if self.control().is_request() {
            let host = match self.header.control.authority() {
                Some(auth) => ControlData::strip_userinfo(auth),
                None => self.header.host()?.ok_or(Error::MissingHost)?,
            };
            w.write_all(b"host: ")?;
            w.write_all(host)?;
            w.write_all(b"\r\n")?;
        }
        Ok(())
    }

    /// Write out an HTTP/1.1 message.
    ///
    /// This always writes a request in authority form, without userinfo.
    /// Other changes are made to protect consumers from critical errors:
    ///
    /// * `Host` fields are written based on the message authority.
    ///
    /// * The framing of the message is determined by trailers and content:
    ///   chunked transfer coding is used if there are trailers, otherwise
    ///   `Content-Length` describes any content.  Any `Content-Length` and
    ///   `Transfer-Encoding` fields in the message are not written out.
    ///
    /// * Connection-specific fields are not written out;
    ///   see [`FieldSection::CONNECTION_SPECIFIC`] for a list of these.
    #[cfg(feature = "http")]
    pub fn write_http(&self, w: &mut impl io::Write) -> Res<()> {
        for info in &self.informational {
            ControlData::Response(info.status()).write_http(w)?;
            info.fields().write_http_safe(w)?;
        }
        self.header.control.write_http(w)?;

        self.write_host(w)?;
        let chunked = !self.trailer.is_empty();
        if chunked {
            w.write_all(b"transfer-encoding: chunked\r\n")?;
        } else if !self.content.is_empty() {
            write!(w, "content-length: {}\r\n", self.content.len())?;
        }
        self.header.write_http_safe(w)?;

        if let ControlData::Response(status) = self.header.control
            && status.has_no_body()
        {
            return Ok(());
        }

        if chunked {
            if !self.content.is_empty() {
                write!(w, "{:x}\r\n", self.content.len())?;
                w.write_all(&self.content)?;
                w.write_all(b"\r\n")?;
            }
            w.write_all(b"0\r\n")?;
            self.trailer.write_http_safe(w)?;
        } else {
            w.write_all(&self.content)?;
        }

        Ok(())
    }

    /// Read a BHTTP message.
    pub fn read_bhttp<T, R>(r: &mut T) -> Res<Self>
    where
        T: BorrowMut<R> + ?Sized,
        R: ReadSeek + ?Sized,
    {
        let t = read_varint(r)?.ok_or(Error::Truncated)?;
        let request = t == 0 || t == 2;
        let mode = Mode::try_from(t)?;

        let mut control = ControlData::read_bhttp(request, r)?;
        let mut informational = Vec::new();
        while let Some(status) = control.informational() {
            let fields = FieldSection::read_bhttp(mode, r)?;
            informational.push(InformationalResponse::new(status, fields));
            control = ControlData::read_bhttp(request, r)?;
        }
        let hfields = FieldSection::read_bhttp(mode, r)?;

        let mut content = read_vec(r)?.unwrap_or_default();
        if mode == Mode::IndeterminateLength && !content.is_empty() {
            loop {
                let mut extra = read_vec(r)?.ok_or(Error::Truncated)?;
                if extra.is_empty() {
                    break;
                }
                content.append(&mut extra);
            }
        }

        let trailer = FieldSection::read_bhttp(mode, r)?;
        if trailer.fields().first().is_some_and(|f| f.name[0] == COLON) {
            return Err(Error::InvalidField);
        }

        Ok(Self {
            informational,
            header: Header::from((control, hfields)),
            content,
            trailer,
        })
    }

    /// Write a BHTTP message.
    pub fn write_bhttp(&self, mode: Mode, w: &mut impl io::Write) -> Res<()> {
        write_varint(self.header.control.code(mode), w)?;
        for info in &self.informational {
            info.write_bhttp(mode, w)?;
        }
        self.header.control.write_bhttp(w)?;
        self.header.write_bhttp(mode, w)?;

        write_vec(&self.content, w)?;
        if mode == Mode::IndeterminateLength && !self.content.is_empty() {
            write_len(0, w)?;
        }
        self.trailer.write_bhttp(mode, w)?;
        Ok(())
    }
}

#[cfg(feature = "http")]
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        let mut buf = Vec::new();
        self.write_http(&mut buf).map_err(|_| std::fmt::Error)?;
        write!(f, "{:?}", String::from_utf8_lossy(&buf))
    }
}

#[test]
fn replace_message_content() {
    let mut m = Message::response(StatusCode::OK);
    m.write_content("a");
    m.set_content(b"new".to_vec());
    assert_eq!(m.content(), b"new");
}
