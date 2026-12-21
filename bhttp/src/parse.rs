#[cfg(feature = "http")]
use std::{borrow::BorrowMut, io::Read};

#[cfg(feature = "http")]
use crate::{Error, ReadSeek, Res};

pub const HTAB: u8 = 0x09;
pub const NL: u8 = 0x0a;
pub const CR: u8 = 0x0d;
pub const SP: u8 = 0x20;
pub const COMMA: u8 = 0x2c;
#[cfg(feature = "http")]
pub const SLASH: u8 = 0x2f;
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

fn is_tchar(x: u8) -> bool {
    x.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&x)
}

/// Field name checks from <https://www.rfc-editor.org/info/rfc9113/#section-8.2.1>
/// Except that it allows uppercase characters in names.
/// See Section 3.6 of RFC 9292: a token, or a pseudo-field that is not control data.
pub fn is_valid_name(n: &[u8], allow_pseudo: bool) -> bool {
    const CONTROL: &[&[u8]] = &[b"method", b"scheme", b"authority", b"path", b"status"];
    let token = if allow_pseudo && let Some(name) = n.strip_prefix(&[COLON]) {
        if CONTROL.contains(&name) {
            return false;
        }
        name
    } else {
        n
    };
    !token.is_empty() && token.iter().all(|&x| is_tchar(x))
}

/// Request control data checks from <https://www.rfc-editor.org/info/rfc9292/#section-3.4>,
/// which takes the values that are allowed for the HTTP/2 pseudo-fields of the
/// same name; see <https://www.rfc-editor.org/info/rfc9113/#section-8.3.1>.
/// An absent authority or path is encoded as a zero-length value.
pub fn is_valid_control(method: &[u8], scheme: &[u8], authority: &[u8], path: &[u8]) -> bool {
    // method = token (Section 9.1 of RFC 9110)
    !method.is_empty()
        && method.iter().all(|&x| is_tchar(x))
        // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) (Section 3.1 of RFC 3986)
        && scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&x| x.is_ascii_alphanumeric() || b"+-.".contains(&x))
        // An authority holds visible ASCII only and carries no userinfo.
        && authority.iter().all(|&x| x.is_ascii_graphic() && x != b'@')
        // A path holds visible ASCII only and carries no fragment.
        && path.iter().all(|&x| x.is_ascii_graphic() && x != b'#')
        // An absent path, the asterisk-form of an OPTIONS request, or a rooted path.
        && matches!(path, b"" | b"*" | [b'/', ..])
}

/// Field value checks from <https://www.rfc-editor.org/info/rfc9113/#section-8.2.1>
pub fn is_valid_value(v: &[u8]) -> bool {
    v.first().is_none_or(|x| !is_ows(*x))
        && v.last().is_none_or(|x| !is_ows(*x))
        && !v.iter().any(|&x| x == 0 || x == NL || x == CR)
}

#[cfg(feature = "http")]
pub fn downcase(n: &mut [u8]) {
    for i in n {
        if *i >= 0x41 && *i <= 0x5a {
            *i += 0x20;
        }
    }
}

#[cfg(feature = "http")]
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

/// Read exactly `len` bytes, allocating only as the bytes arrive.
#[cfg(feature = "http")]
pub fn read_bytes<T, R>(r: &mut T, len: usize) -> Res<Vec<u8>>
where
    T: BorrowMut<R> + ?Sized,
    R: ReadSeek + ?Sized,
{
    let mut buf = Vec::new();
    let read = r
        .borrow_mut()
        .take(u64::try_from(len)?)
        .read_to_end(&mut buf)?;
    if read < len {
        return Err(Error::Truncated);
    }
    Ok(buf)
}
