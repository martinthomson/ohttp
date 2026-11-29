#[cfg(feature = "http")]
use std::borrow::BorrowMut;

#[cfg(feature = "http")]
use crate::{Error, ReadSeek, Res};

pub const HTAB: u8 = 0x09;
#[cfg(feature = "http")]
pub const NL: u8 = 0x0a;
#[cfg(feature = "http")]
pub const CR: u8 = 0x0d;
pub const SP: u8 = 0x20;
pub const COMMA: u8 = 0x2c;
#[cfg(feature = "http")]
pub const SLASH: u8 = 0x2f;
#[cfg(feature = "http")]
pub const COLON: u8 = 0x3a;
#[cfg(feature = "http")]
pub const SEMICOLON: u8 = 0x3b;

pub fn is_ows(x: u8) -> bool {
    x == SP || x == HTAB
}

pub fn trim_ows(v: &[u8]) -> &[u8] {
    for s in 0..v.len() {
        if !is_ows(v[s]) {
            for e in (s..v.len()).rev() {
                if !is_ows(v[e]) {
                    return &v[s..=e];
                }
            }
        }
    }
    &v[..0]
}

#[cfg(feature = "http")]
pub fn is_token(v: &[u8]) -> bool {
    !v.is_empty()
        && v.iter()
            .all(|x| x.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(x))
}

/// Whether writing these values one after the other produces a request target
/// in origin-form, absolute-form, or asterisk-form (RFC 9112, Section 3.2).
/// The scheme is only written if there is an authority.
#[cfg(feature = "http")]
pub fn is_request_target(scheme: &[u8], authority: &[u8], path: &[u8]) -> bool {
    // A request target cannot contain whitespace, controls, or non-ASCII bytes.
    let visible = |v: &[u8]| v.iter().all(u8::is_ascii_graphic);
    if authority.is_empty() {
        return path == b"*" || (path.first() == Some(&SLASH) && visible(path));
    }
    scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter().skip(1)
            .all(|x| x.is_ascii_alphanumeric() || b"+-.".contains(x))
        && visible(authority)
        // These would end the authority early, or (for '@') move its start.
        && !authority.iter().any(|x| b"/?#@\\".contains(x))
        // The authority ends where the path starts.
        && matches!(path.first(), None | Some(b'/' | b'?'))
        && visible(path)
}

#[cfg(feature = "http")]
pub fn downcase(n: &mut [u8]) {
    for i in n {
        if *i >= 0x41 && *i <= 0x5a {
            *i += 0x20;
        }
    }
}

pub fn index_of(v: u8, line: &[u8]) -> Option<usize> {
    for (i, x) in line.iter().enumerate() {
        if *x == v {
            return Some(i);
        }
    }
    None
}

#[cfg(feature = "http")]
pub fn split_at(v: u8, mut line: Vec<u8>) -> Option<(Vec<u8>, Vec<u8>)> {
    index_of(v, &line).map(|i| {
        let tail = line.split_off(i + 1);
        _ = line.pop();
        (line, tail)
    })
}

#[cfg(feature = "http")]
pub fn read_line<T, R>(r: &mut T) -> Res<Vec<u8>>
where
    T: BorrowMut<R> + ?Sized,
    R: ReadSeek + ?Sized,
{
    let mut buf = Vec::new();
    r.borrow_mut().read_until(NL, &mut buf)?;
    let tail = buf.pop();
    if tail != Some(NL) {
        return Err(Error::Truncated);
    }
    if buf.pop().ok_or(Error::Missing(CR))? == CR {
        Ok(buf)
    } else {
        Err(Error::Missing(CR))
    }
}
