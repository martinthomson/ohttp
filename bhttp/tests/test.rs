// Rather than grapple with #[cfg(...)] for every variable and import.
#![cfg(feature = "http")]

use std::{io::Cursor, mem::drop};

use bhttp::{Error, Field, Message, Mode, StatusCode};

const CHUNKED_HTTP: &[u8] = b"HTTP/1.1 200 OK\r\n\
                              Transfer-Encoding: camel, chunked\r\n\
                              \r\n\
                              4\r\n\
                              This\r\n\
                              6\r\n \
                              conte\r\n\
                              13;chunk-extension=foo\r\n\
                              nt contains CRLF.\r\n\
                              \r\n\
                              0\r\n\
                              Trailer: text\r\n\
                              \r\n";
const TRANSFER_ENCODING: &[u8] = b"transfer-encoding";
const CHUNKED_KNOWN: &[u8] = &[
    0x01, 0x40, 0xc8, 0x00, 0x1d, 0x54, 0x68, 0x69, 0x73, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
    0x74, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x61, 0x69, 0x6e, 0x73, 0x20, 0x43, 0x52, 0x4c, 0x46, 0x2e,
    0x0d, 0x0a, 0x0d, 0x07, 0x74, 0x72, 0x61, 0x69, 0x6c, 0x65, 0x72, 0x04, 0x74, 0x65, 0x78, 0x74,
];
const CHUNKED_INDETERMINATE: &[u8] = &[
    0x03, 0x40, 0xc8, 0x00, 0x1d, 0x54, 0x68, 0x69, 0x73, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
    0x74, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x61, 0x69, 0x6e, 0x73, 0x20, 0x43, 0x52, 0x4c, 0x46, 0x2e,
    0x0d, 0x0a, 0x00, 0x07, 0x74, 0x72, 0x61, 0x69, 0x6c, 0x65, 0x72, 0x04, 0x74, 0x65, 0x78, 0x74,
    0x00,
];

/// A sample HTTP/1.1 request with very little in it.
const REQUEST: &[u8] = b"GET /hello.txt HTTP/1.1\r\n\
                         host: www.example.com\r\n\
                         user-agent: curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3\r\n\
                         accept-language: en, mi\r\n\
                         \r\n";

/// That same request in known-length binary form.
const REQUEST_KNOWN: &[u8] = &[
    0x00, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0f, 0x77, 0x77, 0x77, 0x2e,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0a, 0x2f, 0x68, 0x65, 0x6c,
    0x6c, 0x6f, 0x2e, 0x74, 0x78, 0x74, 0x40, 0x6c, 0x04, 0x68, 0x6f, 0x73, 0x74, 0x0f, 0x77, 0x77,
    0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0a, 0x75, 0x73,
    0x65, 0x72, 0x2d, 0x61, 0x67, 0x65, 0x6e, 0x74, 0x34, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37, 0x2e,
    0x31, 0x36, 0x2e, 0x33, 0x20, 0x6c, 0x69, 0x62, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37, 0x2e, 0x31,
    0x36, 0x2e, 0x33, 0x20, 0x4f, 0x70, 0x65, 0x6e, 0x53, 0x53, 0x4c, 0x2f, 0x30, 0x2e, 0x39, 0x2e,
    0x37, 0x6c, 0x20, 0x7a, 0x6c, 0x69, 0x62, 0x2f, 0x31, 0x2e, 0x32, 0x2e, 0x33, 0x0f, 0x61, 0x63,
    0x63, 0x65, 0x70, 0x74, 0x2d, 0x6c, 0x61, 0x6e, 0x67, 0x75, 0x61, 0x67, 0x65, 0x06, 0x65, 0x6e,
    0x2c, 0x20, 0x6d, 0x69, 0x00, 0x00,
];

/// That same request in indeterminate length.
const REQUEST_INDETERMINATE: &[u8] = &[
    0x02, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0f, 0x77, 0x77, 0x77, 0x2e,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0a, 0x2f, 0x68, 0x65, 0x6c,
    0x6c, 0x6f, 0x2e, 0x74, 0x78, 0x74, 0x04, 0x68, 0x6f, 0x73, 0x74, 0x0f, 0x77, 0x77, 0x77, 0x2e,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0a, 0x75, 0x73, 0x65, 0x72,
    0x2d, 0x61, 0x67, 0x65, 0x6e, 0x74, 0x34, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37, 0x2e, 0x31, 0x36,
    0x2e, 0x33, 0x20, 0x6c, 0x69, 0x62, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37, 0x2e, 0x31, 0x36, 0x2e,
    0x33, 0x20, 0x4f, 0x70, 0x65, 0x6e, 0x53, 0x53, 0x4c, 0x2f, 0x30, 0x2e, 0x39, 0x2e, 0x37, 0x6c,
    0x20, 0x7a, 0x6c, 0x69, 0x62, 0x2f, 0x31, 0x2e, 0x32, 0x2e, 0x33, 0x0f, 0x61, 0x63, 0x63, 0x65,
    0x70, 0x74, 0x2d, 0x6c, 0x61, 0x6e, 0x67, 0x75, 0x61, 0x67, 0x65, 0x06, 0x65, 0x6e, 0x2c, 0x20,
    0x6d, 0x69, 0x00, 0x00, 0x00,
];

/// When [`REQUEST`] is re-serialized, it includes an authority, like so.
const REQUEST_WITH_AUTHORITY: &[u8] = b"GET https://www.example.com/hello.txt HTTP/1.1\r\n\
                                        host: www.example.com\r\n\
                                        user-agent: curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3\r\n\
                                        accept-language: en, mi\r\n\
                                        \r\n";

#[test]
fn chunked_read() {
    drop(Message::read_http(&mut Cursor::new(CHUNKED_HTTP)).unwrap());
}

#[test]
fn chunked_read_known() {
    drop(Message::read_bhttp(&mut Cursor::new(CHUNKED_KNOWN)).unwrap());
}

#[test]
fn chunked_read_indeterminate() {
    drop(Message::read_bhttp(&mut Cursor::new(CHUNKED_INDETERMINATE)).unwrap());
}

#[test]
fn chunked_to_known() {
    let m = Message::read_http(&mut Cursor::new(CHUNKED_HTTP)).unwrap();
    assert!(m.header().get(TRANSFER_ENCODING).is_none());

    let mut buf = Vec::new();
    m.write_bhttp(Mode::KnownLength, &mut buf).unwrap();
    println!("result: {}", hex::encode(&buf));
    assert_eq!(&buf[..], CHUNKED_KNOWN);
}

#[test]
fn chunked_to_indeterminate() {
    let m = Message::read_http(&mut Cursor::new(CHUNKED_HTTP)).unwrap();
    assert!(m.header().get(TRANSFER_ENCODING).is_none());

    let mut buf = Vec::new();
    m.write_bhttp(Mode::IndeterminateLength, &mut buf).unwrap();
    println!("result: {}", hex::encode(&buf));
    assert_eq!(&buf[..], CHUNKED_INDETERMINATE);
}

#[test]
fn convert_request() {
    let m = Message::read_http(&mut Cursor::new(REQUEST)).unwrap();
    let mut buf = Vec::new();
    m.write_bhttp(Mode::KnownLength, &mut buf).unwrap();
    println!("result: {}", hex::encode(&buf));
    assert_eq!(&buf[..], REQUEST_KNOWN);

    buf.clear();
    m.write_bhttp(Mode::IndeterminateLength, &mut buf).unwrap();
    println!("result: {}", hex::encode(&buf));
    assert_eq!(&buf[..], REQUEST_INDETERMINATE);
}

#[test]
fn padded_to_http() {
    let mut padded = Vec::from(REQUEST_KNOWN);
    padded.resize(padded.len() + 100, 0);
    let m = Message::read_bhttp(&mut Cursor::new(&padded[..])).unwrap();
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], REQUEST_WITH_AUTHORITY);
}

#[test]
fn truncated_to_http() {
    for (mode, msg) in [
        (Mode::KnownLength, REQUEST_KNOWN),
        (Mode::IndeterminateLength, REQUEST_INDETERMINATE),
    ] {
        let padded = Vec::from(msg);
        assert!(padded.iter().rev().take(2).all(|&x| x == 0));

        for cut in [0, 1, 2] {
            println!("{mode:?} truncated by {cut}");
            let len = padded.len() - cut;
            let m = Message::read_bhttp(&mut Cursor::new(&padded[..len])).unwrap();

            let mut buf = Vec::new();
            m.write_http(&mut buf).unwrap();
            assert_eq!(&buf[..], REQUEST_WITH_AUTHORITY);
        }
    }
}

#[test]
fn tiny_request() {
    const REQUEST: &[u8] = &[
        0x00, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0b, 0x65, 0x78, 0x61,
        0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x01, 0x2f,
    ];
    let m = Message::read_bhttp(&mut Cursor::new(REQUEST)).unwrap();
    assert_eq!(m.control().method().unwrap(), b"GET");
    assert_eq!(m.control().scheme().unwrap(), b"https");
    assert_eq!(m.control().authority().unwrap(), b"example.com");
    assert_eq!(m.control().path().unwrap(), b"/");
    assert!(m.control().status().is_none());
    assert!(m.header().is_empty());
    assert!(m.content().is_empty());
    assert!(m.trailer().is_empty());
}

#[test]
fn tiny_response() {
    const RESPONSE: &[u8] = &[0x01, 0x40, 0xc8];
    let m = Message::read_bhttp(&mut Cursor::new(RESPONSE)).unwrap();
    assert!(m.informational().is_empty());
    assert_eq!(m.control().status().unwrap().code(), 200);
    assert!(m.control().method().is_none());
    assert!(m.control().scheme().is_none());
    assert!(m.control().authority().is_none());
    assert!(m.control().path().is_none());
    assert!(m.header().is_empty());
    assert!(m.content().is_empty());
    assert!(m.trailer().is_empty());
}

#[test]
fn connect_request() {
    const REQUEST: &[u8] = b"CONNECT test.example HTTP/1.1\r\n\
                             Host: example.com\r\n\
                             \r\n";
    let err = Message::read_http(&mut Cursor::new(REQUEST)).unwrap_err();
    assert!(matches!(err, Error::ConnectUnsupported));
}

/// Verify that Connection and Proxy-Connection are stripped out properly.
#[test]
fn connection_header() {
    const REQUEST: &[u8] = b"POST test.example HTTP/1.1\r\n\
                             Host: example.com\r\n\
                             other: test\r\n\
                             Connection: sample\r\n\
                             Connection: other, garbage\r\n\
                             sample: test2\r\n\
                             px: test3\r\n\
                             proXy-connection: px\r\n\
                             \r\n";

    let m = Message::read_http(&mut Cursor::new(REQUEST)).unwrap();
    assert!(m.header().get(b"other").is_none());
    assert!(m.header().get(b"sample").is_none());
    assert!(m.header().get(b"garbage").is_none());
    assert!(m.header().get(b"connection").is_none());
    assert!(m.header().get(b"proxy-connection").is_none());
    assert!(m.header().get(b"px").is_none());
}

/// Verify that a long list of connection options is handled, without
/// taking time that is quadratic in the number of options.
#[test]
fn connection_header_many_options() {
    const COUNT: usize = 100_000;
    let mut request = Vec::from(&b"POST test.example HTTP/1.1\r\nConnection: "[..]);
    for i in 0..COUNT {
        request.extend_from_slice(format!("o{i}, ").as_bytes());
    }
    request.extend_from_slice(b"Last, o0\r\n");
    request.extend_from_slice(b"Host: example.com\r\nlast: test\r\nkept: test2\r\n\r\n");

    let m = Message::read_http(&mut Cursor::new(request)).unwrap();
    assert!(m.header().get(b"connection").is_none());
    assert!(m.header().get(b"last").is_none());
    assert_eq!(m.header().get(b"host"), Some(&b"example.com"[..]));
    assert_eq!(m.header().get(b"kept"), Some(&b"test2"[..]));
    assert_eq!(m.header().len(), 2);
}

/// Verify that connection-specific fields in a binary message are not written to HTTP/1.1.
#[test]
fn connection_fields_not_written() {
    const REQUEST: &[u8] = b"\x02\x03GET\x05https\x00\x01/\
                             \x04host\x0bexample.com\
                             \x0aconnection\x16x-forwarded-for, close\
                             \x0aConnection\x07upgrade\
                             \x10proxy-connection\x0fx-forwarded-for\
                             \x0aKeep-Alive\x09timeout=5\
                             \x02te\x08trailers\
                             \x07UPGRADE\x09websocket\
                             \x00";
    const RESPONSE: &[u8] = b"\x01\x40\x67\x1a\
                              \x0aconnection\x04link\
                              \x04link\x04</a>\
                              \x40\xc8\x00\x00\x00";

    let mut m = Message::read_bhttp(&mut Cursor::new(REQUEST)).unwrap();
    m.put_header("x-forwarded-for", "192.0.2.1");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"GET / HTTP/1.1\r\nhost: example.com\r\nx-forwarded-for: 192.0.2.1\r\n\r\n",
    );

    let m = Message::read_bhttp(&mut Cursor::new(RESPONSE)).unwrap();
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"HTTP/1.1 103 Reason\r\nlink: </a>\r\n\r\nHTTP/1.1 200 Reason\r\n\r\n"
    );

    // `FieldSection::write_http` does no special filtering.
    let mut m = Message::response(StatusCode::OK);
    m.put_trailer("connection", "a");
    m.put_trailer("a", "b");
    let mut buf = Vec::new();
    m.trailer().write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], b"connection: a\r\na: b\r\n\r\n");

    let mut buf = Vec::new();
    m.trailer().write_http_safe(&mut buf).unwrap();
    assert_eq!(&buf[..], b"a: b\r\n\r\n");
}

/// Verify that hop-by-hop headers (other than transfer-encoding) are stripped out properly.
#[test]
fn hop_by_hop() {
    const REQUEST: &[u8] = b"POST test.example HTTP/1.1\r\n\
                             Host: example.com\r\n\
                             keep-alive: 1\r\n\
                             te: trailers\r\n\
                             upgrade: h2c\r\n\
                             \r\n";

    let m = Message::read_http(&mut Cursor::new(REQUEST)).unwrap();
    assert!(m.header().get(b"keep-alive").is_none());
    assert!(m.header().get(b"te").is_none());
    assert!(m.header().get(b"transfer-encoding").is_none());
    assert!(m.header().get(b"upgrade").is_none());
}

/// The `Host` field of an HTTP/1.1 request comes from the authority,
/// over any `Host` field in the message.
#[test]
fn host_from_authority() {
    // GET https://public.example/ with "host: admin.internal".
    const CONTRADICTION: &[u8] = b"\x00\x03GET\x05https\x0epublic.example\x01/\
                                   \x14\x04host\x0eadmin.internal";
    const EXPECTED: &[u8] = b"GET https://public.example/ HTTP/1.1\r\n\
                              host: public.example\r\n\
                              \r\n";

    let mut m = Message::read_bhttp(&mut Cursor::new(CONTRADICTION)).unwrap();
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], EXPECTED);

    // An added host field is simply dropped.
    m.put_header("Host", "other.internal");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], EXPECTED);

    // Without any `Host` field, one is still added.
    let m = Message::request(
        b"GET".to_vec(),
        b"https".to_vec(),
        b"public.example".to_vec(),
        b"/".to_vec(),
    );
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], EXPECTED);

    // Any userinfo in the authority is not written out.
    let m = Message::request(
        b"GET".to_vec(),
        b"https".to_vec(),
        b"user@public.example".to_vec(),
        b"/".to_vec(),
    );
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"GET https://public.example/ HTTP/1.1\r\n\
          host: public.example\r\n\
          \r\n"
    );
}

#[test]
fn bad_http_host() {
    let err = Message::read_http(&mut Cursor::new(
        b"GET https://public.example/ HTTP/1.1\r\nhost: admin.internal\r\n\r\n",
    ))
    .unwrap_err();
    assert!(matches!(err, Error::InvalidField));
}

/// An HTTP/1.1 request with more than one Host field is rejected,
/// even if the values are the same or the request target is absolute.
#[test]
fn multiple_http_host() {
    for req in [
        &b"GET /x HTTP/1.1\r\nhost: public.example\r\nhost: admin.internal\r\n\r\n"[..],
        b"GET /x HTTP/1.1\r\nhost: public.example\r\nHost: public.example\r\n\r\n",
        b"GET https://public.example/ HTTP/1.1\r\nhost: public.example\r\nhost: public.example\r\n\r\n",
    ] {
        let err = Message::read_http(&mut Cursor::new(req)).unwrap_err();
        assert!(matches!(err, Error::InvalidField));
    }
}

/// A BHTTP request without an authority takes the Host field,
/// matching the name case-insensitively, but only if there is exactly one.
#[test]
fn multiple_bhttp_host() {
    let mut m = Message::request(
        b"GET".to_vec(),
        b"https".to_vec(),
        Vec::new(),
        b"/".to_vec(),
    );
    m.put_header("Host", "public.example");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"GET / HTTP/1.1\r\n\
          host: public.example\r\n\
          \r\n"
    );

    m.put_header("host", "admin.internal");
    let err = m.write_http(&mut Vec::new()).unwrap_err();
    assert!(matches!(err, Error::InvalidField));
}

/// A Host field that isn't just `host[:port]` is rejected.
#[test]
fn invalid_http_host() {
    for host in [
        &b"a.example/@b.example"[..],
        b"a b",
        b"user@a.example",
        b"a.example/path",
        b"a.example?q",
        b"a.example#f",
        b"a.example:port",
        b"",
    ] {
        let mut req = b"GET /x HTTP/1.1\r\nhost: ".to_vec();
        req.extend_from_slice(host);
        req.extend_from_slice(b"\r\n\r\n");
        let res = Message::read_http(&mut Cursor::new(&req[..]));
        assert!(
            res.is_err(),
            "accepted host {:?}",
            String::from_utf8_lossy(host)
        );
    }
}

/// A Host field is normalized when it is adopted as the authority.
#[test]
fn normalize_http_host() {
    for (host, expected) in [
        (&b"Example.COM"[..], &b"example.com"[..]),
        (b"example.com:443", b"example.com"),
        (b"example.com:8443", b"example.com:8443"),
        (b"[::1]:8443", b"[::1]:8443"),
        (b"192.0.2.1", b"192.0.2.1"),
    ] {
        let mut req = b"GET /x HTTP/1.1\r\nhost: ".to_vec();
        req.extend_from_slice(host);
        req.extend_from_slice(b"\r\n\r\n");
        let m = Message::read_http(&mut Cursor::new(&req[..])).unwrap();
        assert_eq!(m.control().authority(), Some(expected));
    }
}

/// An absolute-form request target and the Host field are compared
/// after normalization for case and port.
#[test]
fn equivalent_http_host() {
    for req in [
        &b"GET https://www.example.com:443/ HTTP/1.1\r\nhost: www.example.com:443\r\n\r\n"[..],
        b"GET https://Example.com/ HTTP/1.1\r\nhost: Example.com\r\n\r\n",
        b"GET https://Example.com/ HTTP/1.1\r\nhost: Example.com\r\n\r\n",
        b"GET https://example.com/ HTTP/1.1\r\nhost: EXAMPLE.com:0443\r\n\r\n",
    ] {
        let m = Message::read_http(&mut Cursor::new(req)).unwrap();
        assert!(m.control().authority().is_some());
    }
}

/// A server-wide OPTIONS request keeps the asterisk-form of request target
/// when it is written out, whether or not the message has an authority.
#[test]
fn asterisk_request_target() {
    const OPTIONS: &[u8] = b"OPTIONS * HTTP/1.1\r\n\
                             host: example.com\r\n\
                             \r\n";

    let from_http = Message::read_http(&mut Cursor::new(OPTIONS)).unwrap();
    assert_eq!(from_http.control().path(), Some(&b"*"[..]));
    assert_eq!(from_http.control().authority(), Some(&b"example.com"[..]));

    // The same control data, with and without an authority.
    let mut no_authority = Message::request(
        b"OPTIONS".to_vec(),
        b"https".to_vec(),
        Vec::new(),
        b"*".to_vec(),
    );
    no_authority.put_header("host", "example.com");
    for m in [&from_http, &no_authority] {
        let mut buf = Vec::new();
        m.write_http(&mut buf).unwrap();
        assert_eq!(&buf[..], OPTIONS);

        for mode in [Mode::KnownLength, Mode::IndeterminateLength] {
            let mut wire = Vec::new();
            m.write_bhttp(mode, &mut wire).unwrap();
            let binary = Message::read_bhttp(&mut Cursor::new(&wire[..])).unwrap();
            let mut buf = Vec::new();
            binary.write_http(&mut buf).unwrap();
            assert_eq!(&buf[..], OPTIONS);
        }
    }
}

/// Verify that very bad chunked encoding produces an error.
#[test]
fn bad_chunked() {
    const REQUEST: &[u8] = b"POST /whatever HTTP/1.1\r\n\
                             Host: example.com\r\n\
                             Transfer-Encoding: chunked\r\n\
                             \r\n";

    let e = Message::read_http(&mut Cursor::new(REQUEST)).unwrap_err();
    assert!(matches!(e, Error::Truncated), "{e:?}");
}

/// A chunk size that doesn't match the chunk data is an error.
#[test]
fn bad_chunk_size() {
    const SHORT: &[u8] = b"HTTP/1.1 200 OK\r\n\
                           Transfer-Encoding: chunked\r\n\
                           \r\n\
                           1\r\n\
                           ab\r\n\
                           0\r\n\
                           \r\n";
    const LONG: &[u8] = b"HTTP/1.1 200 OK\r\n\
                          Transfer-Encoding: chunked\r\n\
                          \r\n\
                          4\r\n\
                          ab\r\n\
                          0\r\n\
                          \r\n";

    for response in [SHORT, LONG] {
        let e = Message::read_http(&mut Cursor::new(response)).unwrap_err();
        assert!(matches!(e, Error::Missing(b'\r')));
    }
}

/// Ensure that bad UTF-8 can't leak into logs.
#[test]
fn bad_utf8_error_omits_content() {
    const REQUEST: &[u8] = b"GET https://test.example/?q=\xf6&secret HTTP/1.1\r\n\r\n";

    let e = Message::read_http(&mut Cursor::new(REQUEST)).unwrap_err();
    assert!(matches!(e, Error::CharacterEncoding(_)));
    let debug = format!("{e:?}");
    assert!(!debug.contains("secret") && !debug.contains("115, 101, 99"));
}

/// A 204 or 304 response ends with its header section in HTTP/1.1,
/// so content and trailers are not written out.
#[test]
fn no_content_status_to_http() {
    for status in [204_u16, 304] {
        let control = format!("HTTP/1.1 {status} Reason\r\n");
        let mut m = Message::response(StatusCode::try_from(status).unwrap());
        m.write_content("a");
        let mut buf = Vec::new();
        m.write_http(&mut buf).unwrap();
        assert_eq!(
            buf,
            format!("{control}content-length: 1\r\n\r\n").as_bytes(),
        );

        m.put_trailer("t", "value");
        let mut buf = Vec::new();
        m.write_http(&mut buf).unwrap();
        assert_eq!(
            buf,
            format!("{control}transfer-encoding: chunked\r\n\r\n").as_bytes(),
        );
    }

    // A 200 status includes the body.
    let mut m = Message::response(StatusCode::OK);
    m.write_content("a");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"HTTP/1.1 200 Reason\r\ncontent-length: 1\r\n\r\na"
    );
}

/// If a length field overruns the buffer, stop.
#[test]
fn oversized() {
    const REQUEST: &[u8] = &[0x00, 0x01];
    let e = Message::read_bhttp(&mut Cursor::new(REQUEST)).unwrap_err();
    assert!(matches!(e, Error::Truncated));
}

/// If a length field overruns the buffer, stop before over-allocating.
#[test]
fn oversized_max() {
    const REQUEST: &[u8] = &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let e = Message::read_bhttp(&mut Cursor::new(REQUEST)).unwrap_err();
    assert!(matches!(e, Error::Truncated));
}

/// A field line with an empty name is not read from HTTP/1.1.
#[test]
fn empty_field_name_read() {
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                              : value\r\n\
                              \r\n";

    let e = Message::read_http(&mut Cursor::new(RESPONSE)).unwrap_err();
    assert!(matches!(e, Error::EmptyFieldName));
}

/// An empty field name would end a field section early, so it can't be added.
#[test]
#[should_panic(expected = "field name is empty")]
fn empty_field_name_header() {
    let mut m = Message::read_http(&mut Cursor::new(REQUEST)).unwrap();
    m.put_header("", "value");
}

#[test]
#[should_panic(expected = "field name is empty")]
fn empty_field_name_trailer() {
    let mut m = Message::read_http(&mut Cursor::new(REQUEST)).unwrap();
    m.put_trailer("", "value");
}

#[test]
#[should_panic(expected = "field name is empty")]
fn empty_field_name_new() {
    _ = Field::new(Vec::new(), b"value".to_vec());
}

/// Framing fields in a message are not copied to HTTP/1.1,
/// which is framed according to the content of the message.
#[test]
fn framing_fields_not_copied() {
    let mut m = Message::request(
        b"POST".to_vec(),
        b"https".to_vec(),
        Vec::new(),
        b"/".to_vec(),
    );
    m.put_header("host", "example.com");
    m.put_header("content-length", "200");
    m.put_header("Content-Length", "300");
    m.put_header("transfer-encoding", "chunked");
    m.put_header("Transfer-Encoding", "chunked");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], b"POST / HTTP/1.1\r\nhost: example.com\r\n\r\n");

    m.write_content(b"abc");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"POST / HTTP/1.1\r\nhost: example.com\r\ncontent-length: 3\r\n\r\nabc"
    );
}

/// A message with trailers is written with chunked transfer coding,
/// and any framing fields in the message are still not copied.
#[test]
fn trailers_to_http() {
    const EXPECTED: &[u8] = b"HTTP/1.1 200 Reason\r\n\
                              transfer-encoding: chunked\r\n\
                              \r\n\
                              1d\r\n\
                              This content contains CRLF.\r\n\
                              \r\n\
                              0\r\n\
                              trailer: text\r\n\
                              \r\n";

    let m = Message::read_bhttp(&mut Cursor::new(CHUNKED_KNOWN)).unwrap();
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], EXPECTED);

    let mut m = Message::read_http(&mut Cursor::new(EXPECTED)).unwrap();
    m.put_header("content-length", "1");
    m.put_trailer("content-length", "1");
    m.put_trailer("transfer-encoding", "chunked");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(&buf[..], EXPECTED);

    let mut m = Message::response(StatusCode::OK);
    m.put_trailer("trailer", "text");
    let mut buf = Vec::new();
    m.write_http(&mut buf).unwrap();
    assert_eq!(
        &buf[..],
        b"HTTP/1.1 200 Reason\r\ntransfer-encoding: chunked\r\n\r\n0\r\ntrailer: text\r\n\r\n"
    );
}

/// Section 3.6 of RFC 9292 makes a message with any of these field lines invalid.
#[test]
fn invalid_fields() {
    const INVALID: &[(&[u8], &[u8])] = &[
        (b" ", b"value"),
        (b"na me", b"value"),
        (b"na\r\nme", b"value"),
        (b"na(me", b"value"),
        (b"na\xffme", b"value"),
        (b"na:me", b"value"),
        (b":", b"value"),
        (b":status", b"500"),
        (b"name", b"va\r\nlue"),
        (b"name", b"va\0lue"),
        (b"name", b" value"),
        (b"name", b"value\t"),
    ];

    fn read(name: &[u8], value: &[u8], mode: Mode) -> Result<Message, Error> {
        let mut m = Message::response(StatusCode::OK);
        m.put_header(name, value);
        let mut buf = Vec::new();
        m.write_bhttp(mode, &mut buf).unwrap();
        Message::read_bhttp(&mut Cursor::new(&buf[..]))
    }

    for mode in [Mode::KnownLength, Mode::IndeterminateLength] {
        for (name, value) in INVALID {
            let e = read(name, value, mode).unwrap_err();
            assert!(matches!(e, Error::InvalidField));
        }
        for name in [&b":protocol"[..], b"Name"] {
            let m = read(name, b"a value", mode).unwrap();
            assert_eq!(m.header().get(name), Some(&b"a value"[..]));
        }
    }
}

/// Section 3.4 of RFC 9292 gives request control data the same values as the
/// HTTP/2 pseudo-fields of the same name.  Anything else can change the framing
/// or the target of an HTTP/1.1 request that is written from the message.
#[test]
fn invalid_control_data() {
    /// Method, scheme, authority, and path.
    type Control = (&'static [u8], &'static [u8], &'static [u8], &'static [u8]);

    const INVALID: &[Control] = &[
        // A method that splits the request line in two.
        (
            b"GET /x HTTP/1.1\r\nhost: evil.example\r\n\r\nGET",
            b"https",
            b"example.com",
            b"/",
        ),
        (b"", b"https", b"example.com", b"/"),
        (b"GE(T", b"https", b"example.com", b"/"),
        (b"GET", b"", b"example.com", b"/"),
        (b"GET", b"https\r\nx-injected: yes", b"example.com", b"/"),
        (b"GET", b"http://evil.example/", b"example.com", b"/"),
        (b"GET", b"https", b"example.com\r\nx-injected: yes", b"/"),
        (b"GET", b"https", b"exa mple.com", b"/"),
        (b"GET", b"https", b"example.com", b"/a\r\nx-injected: yes"),
        (b"GET", b"https", b"example.com", b"/a b"),
        // Userinfo in the authority moves the target host.
        (b"GET", b"https", b"example.com@evil.example", b"/"),
        // A fragment is not part of the request target.
        (b"GET", b"https", b"example.com", b"/a#b"),
        // A path that is neither absent, asterisk-form, nor rooted.
        (b"GET", b"https", b"example.com", b"a"),
        (b"GET", b"https", b"example.com", b"https://evil.example/"),
    ];
    const VALID: &[Control] = &[
        (b"GET", b"https", b"", b"/"),
        (b"GET", b"https", b"example.com", b""),
        (b"OPTIONS", b"https", b"example.com", b"*"),
        // A method is a token and a scheme is case-insensitive, so neither is
        // tied to one case.
        (b"get", b"HTTPS", b"example.com", b"/"),
        (b"pAtCh", b"hTtP", b"example.com", b"/"),
        // A literal address in the authority, with and without a port.
        (b"GET", b"https", b"192.0.2.1", b"/"),
        (b"GET", b"https", b"192.0.2.1:8443", b"/"),
        (b"GET", b"https", b"[2001:db8::1]", b"/"),
        (b"GET", b"https", b"[2001:db8::1]:8443", b"/"),
        (b"GET", b"https", b"example.com:8443", b"/"),
    ];

    fn read(control: Control, mode: Mode) -> Result<Message, Error> {
        let (method, scheme, authority, path) = control;
        let m = Message::request(
            method.to_vec(),
            scheme.to_vec(),
            authority.to_vec(),
            path.to_vec(),
        );
        let mut buf = Vec::new();
        m.write_bhttp(mode, &mut buf).unwrap();
        Message::read_bhttp(&mut Cursor::new(&buf[..]))
    }

    for mode in [Mode::KnownLength, Mode::IndeterminateLength] {
        for &control in INVALID {
            let e = read(control, mode).unwrap_err();
            assert!(matches!(e, Error::InvalidField), "{control:?}");
        }
        for &control in VALID {
            assert!(read(control, mode).is_ok(), "{control:?}");
        }
    }
}

// A pseudo-field following a regular field is not allowed.
#[test]
fn invalid_pseudo_field() {
    const INVALID_PSEUDO: &[u8] = &[
        0x03, 0x40, 0xc8, 0x01, 0x6e, 0x01, 0x76, 0x02, 0x3a, 0x61, 0x01, 0x78, 0x00, 0x00,
    ];
    let err = Message::read_bhttp(&mut Cursor::new(INVALID_PSEUDO)).unwrap_err();
    assert!(matches!(err, Error::InvalidField));
}

/// Trailers can't include even valid pseudo-headers.
#[test]
fn pseudo_header_trailer() {
    const PSEUDO_TRAILER: &[u8] = &[
        0x03, 0x40, 0xc8, 0x01, 0x6e, 0x01, 0x76, 0x00, 0x00, 0x02, 0x3a, 0x61, 0x01, 0x78, 0x00,
    ];

    let err = Message::read_bhttp(&mut Cursor::new(PSEUDO_TRAILER)).unwrap_err();
    assert!(matches!(err, Error::InvalidField));
}

/// Merging an empty cookie does not leave a value that ends in whitespace.
#[test]
fn empty_cookie() {
    const REQUEST: &[u8] = &[
        0x02, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x00, 0x01, 0x2f, 0x06,
        0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x01, 0x61, 0x06, 0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65,
        0x00, 0x00, 0x00, 0x00,
    ];
    let m = Message::read_bhttp(&mut Cursor::new(REQUEST)).unwrap();
    assert_eq!(m.header().get(b"cookie"), Some(&b"a"[..]));
}

/// An informational status code cannot be the final status code of a response.
#[test]
#[should_panic(expected = "informational status cannot be the final status of a response")]
fn informational_final_status() {
    _ = Message::response(StatusCode::try_from(103_u16).unwrap());
}

/// An HTTP/1.1 message with an invalid Content-Length field is rejected,
/// including one with more than one field, even if the values match.
#[test]
fn invalid_content_length() {
    for msg in [
        &b"POST /x HTTP/1.1\r\nhost: a.example\r\ncontent-length: +5\r\n\r\nhello"[..],
        b"POST /x HTTP/1.1\r\nhost: a.example\r\ncontent-length: 0\r\ncontent-length: 5\r\n\r\nhello",
        b"POST /x HTTP/1.1\r\nhost: a.example\r\ncontent-length: 5\r\ncontent-length: 5\r\n\r\nhello",
        b"POST /x HTTP/1.1\r\nhost: a.example\r\nContent-Length: 5\r\ncontent-length: 0\r\n\r\nhello",
    ] {
        let err = Message::read_http(&mut Cursor::new(msg)).unwrap_err();
        assert!(matches!(err, Error::InvalidField), "{err:?}");
    }
}

/// A field line read from HTTP/1.1 is held to the same rules as one read
/// from BHTTP, so an invalid name or value is rejected rather than copied.
#[test]
fn invalid_http_field() {
    for msg in [
        // Whitespace before the colon makes `transfer-encoding` framing here,
        // but not at a hop that applies RFC 9112, Section 5.1.
        &b"POST /x HTTP/1.1\r\nhost: a.example\r\ncontent-length: 0\r\n\
           transfer-encoding : chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"[..],
        b"GET /x HTTP/1.1\r\nhost: a.example\r\nname\t: v\r\n\r\n",
        // A field name has to be a token.
        b"GET /x HTTP/1.1\r\nhost: a.example\r\nbad name: v\r\n\r\n",
        // A field value cannot carry NUL, including by way of obs-fold.
        b"GET /x HTTP/1.1\r\nhost: a.example\r\nname: v\r\n \x00evil\r\n\r\n",
    ] {
        let err = Message::read_http(&mut Cursor::new(msg)).unwrap_err();
        assert!(matches!(err, Error::InvalidField), "{err:?}");
    }
}

/// If Content-Length overruns the input, stop before over-allocating.
#[test]
fn oversized_content_length() {
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                              Content-Length: 9223372036854775807\r\n\
                              \r\n";

    let e = Message::read_http(&mut Cursor::new(RESPONSE)).unwrap_err();
    assert!(matches!(e, Error::Truncated));
}

/// If a chunk size overruns the input, stop before over-allocating.
#[test]
fn oversized_chunk() {
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                              Transfer-Encoding: chunked\r\n\
                              \r\n\
                              7fffffffffffffff\r\n";

    let e = Message::read_http(&mut Cursor::new(RESPONSE)).unwrap_err();
    assert!(matches!(e, Error::Truncated));
}

/// A field line that holds only whitespace is an obs-fold, not the end of the
/// field section, so the field lines after it are not read as content.
#[test]
fn whitespace_field_section_end() {
    for msg in [
        // A second request hidden behind the whitespace line.
        &b"POST /x HTTP/1.1\r\nhost: a.example\r\ncontent-length: 0\r\n \r\n\
           POST /y HTTP/1.1\r\nhost: a.example\r\ncontent-length: 5\r\n\r\nhello"[..],
        // The same in a trailer section.
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
          0\r\nt: v\r\n\t\r\nu: v\r\n\r\n",
    ] {
        let err = Message::read_http(&mut Cursor::new(msg)).unwrap_err();
        assert!(matches!(err, Error::InvalidField), "{err:?}");
    }

    // With no field line to fold onto, the line is still not a terminator.
    const FIRST: &[u8] = b"GET /x HTTP/1.1\r\n \r\nhost: a.example\r\n\r\n";
    let err = Message::read_http(&mut Cursor::new(FIRST)).unwrap_err();
    assert!(matches!(err, Error::ObsFold), "{err:?}");
}

/// Transfer coding names are case-insensitive (RFC 9110, Section 7.6.1) and
/// repeated fields combine in order (RFC 9110, Section 5.3), so the chunked
/// coding is the final coding in each of these.
#[test]
fn final_transfer_coding() {
    for te in [
        "transfer-encoding: Chunked\r\n",
        "transfer-encoding: CHUNKED\r\n",
        "transfer-encoding: camel, Chunked\r\n",
        "transfer-encoding: camel\r\ntransfer-encoding: chunked\r\n",
    ] {
        let msg = format!("HTTP/1.1 200 OK\r\n{te}\r\n5\r\nhello\r\n0\r\n\r\n");
        let m = Message::read_http(&mut Cursor::new(msg.as_bytes())).unwrap();
        assert_eq!(m.content(), b"hello", "{te}");
    }

    // Here the chunked coding is not the final coding, so it does not frame the content.
    const RAW: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked, camel\r\n\r\nraw";
    let m = Message::read_http(&mut Cursor::new(RAW)).unwrap();
    assert_eq!(m.content(), b"raw");
}
