//! Just enough HTTP/1.1 to serve a wallet to a browser on this machine.
//!
//! Hand-rolled, like [`crate::wire`], and for a sharper reason. This is
//! the process that holds a private key: every crate it pulls in is
//! code that can read that key, and a general-purpose web framework is
//! a few hundred of them. What is actually needed here is a request
//! line, a handful of headers, a bounded body, and a response -- small
//! enough to read in one sitting and to bound explicitly.
//!
//! It serves one origin, on the loopback interface, to one browser. It
//! is not a web server and should never be pointed at a network.

use std::collections::HashMap;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::NetworkError;

/// The most a request line and its headers may be. A browser's own
/// requests are well under 2 KB; anything larger is not a browser.
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// The most a request body may be. The largest thing this API accepts
/// is a payment: an address, an amount and a 64-character reference.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// One request, as much of it as this needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    /// The path with no query string.
    pub path: String,
    /// The query string, already split into pairs. Repeats keep the
    /// first, which is the conventional reading and the safer one: a
    /// request that smuggles `?rounds=1&rounds=99999` gets the first.
    pub query: HashMap<String, String>,
    /// Header names lowercased, because their case means nothing and
    /// treating it as if it did is how a check gets bypassed.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    /// Parse a request that has already been read whole.
    ///
    /// Deliberately strict. Anything it does not understand is an
    /// error rather than a guess -- this parser faces a browser that
    /// can be told what to send by any page the person happens to have
    /// open, so "be liberal in what you accept" is the wrong instinct.
    pub fn parse(head: &str, body: Vec<u8>) -> Result<Self, NetworkError> {
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split(' ');
        let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(NetworkError::Corrupt("malformed request line".into()));
        };
        if parts.next().is_some() {
            return Err(NetworkError::Corrupt("extra words in the request line".into()));
        }
        if !version.starts_with("HTTP/1.") {
            return Err(NetworkError::Corrupt("not HTTP/1.x".into()));
        }

        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, parse_query(query)),
            None => (target, HashMap::new()),
        };

        let mut headers = HashMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(NetworkError::Corrupt("malformed header".into()));
            };
            headers
                .entry(name.trim().to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_string());
        }

        Ok(HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query,
            headers,
            body,
        })
    }
}

/// Percent-decode and split `a=1&b=2`. A pair with no `=` is ignored
/// rather than treated as an empty value.
fn parse_query(query: &str) -> HashMap<String, String> {
    let mut pairs = HashMap::new();
    for pair in query.split('&') {
        if let Some((name, value)) = pair.split_once('=') {
            pairs
                .entry(percent_decode(name))
                .or_insert_with(|| percent_decode(value));
        }
    }
    pairs
}

/// Byte by byte, never by slicing the `str`.
///
/// It used to slice the text to read the two digits after a `%`, and a
/// `%` followed by a multi-byte character put the end of that slice
/// inside the character -- which panics. Fuzzing found it in under a
/// thousand inputs: any page the person had open could send one, and it
/// happened during parsing, before the token was ever checked. The
/// daemon survived because tokio contains a panic to its task, which is
/// luck rather than design. Reading the digits as bytes cannot land
/// inside a character, and also stops `u8::from_str_radix` accepting a
/// sign, which made `%+5` decode as if it were `%05`.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2])) {
                (Some(high), Some(low)) => {
                    out.push(high << 4 | low);
                    i += 3;
                }
                // Not a real escape: keep it as written rather than
                // silently dropping a character.
                _ => {
                    out.push(bytes[i]);
                    i += 1;
                }
            },
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Read one request off the wire, bounded at both ends.
pub async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, NetworkError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(at) = find_head_end(&buffer) {
            break at;
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(NetworkError::Corrupt("request head too large".into()));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(NetworkError::Corrupt("connection closed mid-request".into()));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut body = buffer[head_end + 4..].to_vec();

    let length: usize = HttpRequest::parse(&head, Vec::new())?
        .header("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(NetworkError::Corrupt("request body too large".into()));
    }
    while body.len() < length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(NetworkError::Corrupt("connection closed mid-body".into()));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);

    HttpRequest::parse(&head, body)
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Write a response and close. No keep-alive: one request per
/// connection is what [`crate::wire`] does too, and it is one less
/// thing to get wrong.
pub async fn respond(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), NetworkError> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Error",
    };
    // `no-store` because these pages and answers are a wallet's
    // balance and history; `nosniff` and a denied frame because this
    // is served to a browser that other pages are also talking to.
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// Open a response that stays open: server-sent events.
///
/// What a wallet wants instead of a page asking "anything yet?" on a
/// timer. The connection is held and written to when there is something
/// to say, so a payment shows up when it lands rather than up to a
/// polling interval later.
pub async fn begin_event_stream(stream: &mut TcpStream) -> Result<(), NetworkError> {
    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream\r\n\
                Cache-Control: no-store\r\n\
                X-Content-Type-Options: nosniff\r\n\
                Connection: close\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// One event, or -- with no data -- a comment that keeps the connection
/// warm and, more usefully, fails once the browser has gone away. That
/// failure is the only notice a server gets that a tab was closed.
pub async fn send_event(stream: &mut TcpStream, data: Option<&str>) -> Result<(), NetworkError> {
    let frame = match data {
        Some(data) => format!("data: {data}\n\n"),
        None => ": still here\n\n".to_string(),
    };
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Whether a request really came from a browser pointed at this
/// machine, rather than from a page somewhere else that found its way
/// here.
///
/// Two checks, and both are needed. The token is what stops any site
/// you happen to have open from spending your money: a browser will
/// happily let a page POST to `127.0.0.1` without asking anyone, and
/// without a secret it does not know, a wallet that signs on request
/// is a wallet anyone can drain. The `Host` check is what stops the
/// same trick played through DNS -- a name the attacker controls that
/// resolves to 127.0.0.1 would otherwise look local to the browser and
/// carry the page's own origin.
pub fn is_authentic(request: &HttpRequest, token: &str) -> bool {
    let host_is_local = request
        .header("host")
        .map(|host| {
            let name = host.rsplit_once(':').map(|(name, _)| name).unwrap_or(host);
            name == "localhost" || name == "127.0.0.1" || name == "[::1]"
        })
        .unwrap_or(false);

    let presented = request
        .header("x-depan-token")
        .or_else(|| request.query("token"))
        .unwrap_or_default();

    host_is_local && constant_time_eq(presented.as_bytes(), token.as_bytes())
}

/// Compared without an early exit, so the time taken says nothing
/// about how much of the token was right.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(path: &str) -> HttpRequest {
        HttpRequest::parse(&format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8577"), Vec::new()).unwrap()
    }

    #[test]
    fn a_request_line_and_headers_come_apart() {
        let request = HttpRequest::parse(
            "POST /api/send HTTP/1.1\r\nHost: localhost:8577\r\nContent-Type: application/json",
            b"{}".to_vec(),
        )
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/send");
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.body, b"{}");
    }

    #[test]
    fn header_names_are_matched_without_regard_to_case() {
        // A check that only matched one spelling would be a check an
        // attacker gets to choose to fail.
        let request =
            HttpRequest::parse("GET / HTTP/1.1\r\nHOST: localhost\r\nX-Depan-Token: abc", Vec::new()).unwrap();
        assert_eq!(request.header("host"), Some("localhost"));
        assert_eq!(request.header("x-depan-token"), Some("abc"));
    }

    #[test]
    fn a_query_string_is_split_and_decoded() {
        let request = get("/api/payments?rounds=60&note=blue%20widget");
        assert_eq!(request.path, "/api/payments");
        assert_eq!(request.query("rounds"), Some("60"));
        assert_eq!(request.query("note"), Some("blue widget"));
    }

    #[test]
    fn a_percent_before_a_multibyte_character_does_not_panic() {
        // The input fuzzing found, reduced: a `%` followed by bytes
        // that are not UTF-8, which become U+FFFD -- three bytes -- by
        // the time they are text. Slicing two characters' worth after
        // the `%` used to end inside it.
        let request = HttpRequest::parse(
            &String::from_utf8_lossy(b"GET /api/qr?data=depan%\xff\xff3A HTTP/1.1\r\nHost: 127.0.0.1"),
            Vec::new(),
        )
        .unwrap();
        assert!(request.query("data").unwrap().starts_with("depan%"), "kept as written, not dropped");

        // And the same next to a real multi-byte character, not only a
        // replacement one.
        let request =
            HttpRequest::parse("GET /?note=%é1 HTTP/1.1\r\nHost: localhost", Vec::new()).unwrap();
        assert_eq!(request.query("note"), Some("%é1"));
    }

    #[test]
    fn a_sign_is_not_a_hex_digit() {
        // `u8::from_str_radix` accepts a leading `+`, so `%+5` used to
        // decode to byte 5. An escape is two hex digits and nothing else.
        let request = HttpRequest::parse("GET /?x=%+5 HTTP/1.1\r\nHost: localhost", Vec::new()).unwrap();
        assert_eq!(request.query("x"), Some("% 5"), "kept, with `+` read as the space it encodes");
        assert_eq!(get("/?x=%41%4a%4A").query("x"), Some("AJJ"), "real escapes still decode, either case");
    }

    #[test]
    fn a_repeated_parameter_keeps_the_first() {
        // Smuggling a second value past a check that read the first is
        // an old trick; there is no reading here that it works on.
        let request = get("/api/payments?rounds=1&rounds=999999");
        assert_eq!(request.query("rounds"), Some("1"));
    }

    #[test]
    fn nonsense_is_refused_rather_than_guessed_at() {
        for head in [
            "GET",
            "GET /",
            "GET / HTTP/1.1 extra",
            "GET / SPDY/3",
            "GET / HTTP/1.1\r\nnot-a-header",
        ] {
            assert!(
                HttpRequest::parse(head, Vec::new()).is_err(),
                "{head:?} should not parse"
            );
        }
    }

    #[test]
    fn a_request_without_the_token_is_not_authentic() {
        // The one that matters: a page on any site can POST here, and
        // the only thing it cannot do is know this.
        let request = get("/api/account");
        assert!(!is_authentic(&request, "s3cret"));
    }

    #[test]
    fn the_token_is_accepted_in_a_header_or_a_query() {
        // The header is what the page uses; the query is what makes a
        // bookmarked link work.
        let header = HttpRequest::parse(
            "GET /api/account HTTP/1.1\r\nHost: 127.0.0.1:8577\r\nX-Depan-Token: s3cret",
            Vec::new(),
        )
        .unwrap();
        assert!(is_authentic(&header, "s3cret"));
        assert!(is_authentic(&get("/api/account?token=s3cret"), "s3cret"));
        assert!(!is_authentic(&get("/api/account?token=s3crew"), "s3cret"));
    }

    #[test]
    fn a_request_for_somebody_elses_host_is_refused() {
        // DNS rebinding: a name the attacker owns, pointed at
        // 127.0.0.1. The browser thinks it is talking to that site and
        // hands over the site's own origin -- but it still sends the
        // name it asked for, and this is where that gets caught.
        let rebound = HttpRequest::parse(
            "GET /api/account HTTP/1.1\r\nHost: wallet.attacker.example\r\nX-Depan-Token: s3cret",
            Vec::new(),
        )
        .unwrap();
        assert!(!is_authentic(&rebound, "s3cret"));
    }

    #[test]
    fn a_head_with_no_end_is_not_read_forever() {
        // Bounded before it is parsed, so a connection that never
        // finishes its headers costs a fixed amount of memory.
        assert!(find_head_end(b"GET / HTTP/1.1\r\nHost: x").is_none());
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\nbody"), Some(14));
    }
}
