//! Minimal JSON-RPC client over HTTP and HTTPS. Used by the command line and by full nodes that follow the network.
//!
//! Nothing received here is trusted, with or without encryption: blocks carry the signatures of the validators and are
//! fully verified, and transactions are signed by their senders. HTTPS hides what a node asks for and lets the command
//! line rely on the answers of a server it knows. Certificates are always checked, there is no switch to turn that off.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Upper limit for one response.
const MAX_RESPONSE: u64 = 32 << 20;

pub fn call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let (tls, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return Err("the address must start with https:// or http://".into()),
    };
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".into()),
    };
    let target = if host.contains(':') { host.to_string() } else { format!("{host}:{}", if tls { 443 } else { 80 }) };
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let s = connect(&target).map_err(|e| format!("{host}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    s.set_write_timeout(Some(Duration::from_secs(15))).ok();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: abium/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    let answer = if tls { exchange(encrypt(s, target.rsplit_once(':').map_or(host, |(h, _)| h))?, &request) } else { exchange(s, &request) };
    let (status, body) = answer.map_err(|e| format!("{host}: {e}"))?;
    if status != "200" {
        return Err(format!("{host}: HTTP {status}"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("{host}: {e}"))?;
    match v.get("error") {
        Some(e) => Err(e["message"].as_str().unwrap_or("error").to_string()),
        None => Ok(v["result"].clone()),
    }
}

/// Tries every address of the name: often the first one is IPv6 and does not answer.
fn connect(target: &str) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
    for addr in target.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn exchange(mut s: impl Read + Write, request: &str) -> std::io::Result<(String, Vec<u8>)> {
    s.write_all(request.as_bytes())?;
    s.flush()?;
    read_response(s)
}

/// TLS with the root certificates of Mozilla that are built into the binary.
///
/// `ring` is marked as deprecated because it has no post-quantum key exchange. That protects secrets recorded today from
/// being read later, and there are none here: blocks and transactions are public. The other provider needs a C toolchain.
#[allow(deprecated)]
fn encrypt(s: TcpStream, host: &str) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let versions = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()));
        Arc::new(
            versions
                .with_safe_default_protocol_versions()
                .expect("ring supports TLS 1.2 and 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| format!("{host}: not a valid host name"))?;
    let c = rustls::ClientConnection::new(config.clone(), name).map_err(|e| format!("{host}: {e}"))?;
    Ok(rustls::StreamOwned::new(c, s))
}

/// Status code and body. Does not wait for the connection to close: some proxies do that seconds later.
fn read_response(s: impl Read) -> std::io::Result<(String, Vec<u8>)> {
    let mut r = BufReader::new(s.take(MAX_RESPONSE));
    let (mut status, mut length, mut chunked, mut line) = (String::new(), None, false, String::new());
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if status.is_empty() {
            status = l.split_whitespace().nth(1).unwrap_or("?").to_string();
        } else if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse::<u64>().ok();
            }
            if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.trim().eq_ignore_ascii_case("chunked");
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            line.clear();
            r.read_line(&mut line)?;
            let n = u64::from_str_radix(line.trim_end().split(';').next().unwrap_or(""), 16).map_err(|_| std::io::ErrorKind::InvalidData)?;
            if n == 0 {
                return Ok((status, body));
            }
            if (r.by_ref().take(n).read_to_end(&mut body)? as u64) < n {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            r.read_exact(&mut [0u8; 2])?;
        }
    }
    match length {
        Some(n) => {
            if (r.take(n).read_to_end(&mut body)? as u64) < n {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
        None => {
            r.read_to_end(&mut body)?;
        }
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_need_a_known_scheme() {
        for url in ["abiumhub.ru/rpc", "ftp://abiumhub.ru", "", "https:/abiumhub.ru"] {
            assert!(call(url, "abm_status", json!([])).unwrap_err().contains("must start with"), "{url}");
        }
    }

    /// A server that does not speak TLS must be an error, never a silent step back to plain HTTP.
    #[test]
    fn https_never_falls_back_to_http() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut first = [0u8; 1];
            s.read_exact(&mut first).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"result\": 1}").ok();
            first[0]
        });
        // the name may stand for ::1 first, where nobody listens
        assert!(call(&format!("https://localhost:{port}/"), "abm_status", json!([])).is_err());
        assert_eq!(t.join().unwrap(), 22, "the first byte is a TLS handshake, not a request in the clear");
    }

    #[test]
    fn response_ends_at_its_length() {
        let get = |s: &str| read_response(std::io::Cursor::new(s.as_bytes().to_vec())).map(|(a, b)| (a, String::from_utf8(b).unwrap()));
        assert_eq!(get("HTTP/1.1 200 OK\r\ncontent-Length: 2\r\n\r\n{}rest").unwrap(), ("200".into(), "{}".into()));
        assert_eq!(get("HTTP/1.0 200 OK\r\n\r\n{\"a\":1}").unwrap(), ("200".into(), "{\"a\":1}".into()));
        assert_eq!(get("HTTP/1.1 503 Busy\r\n\r\n").unwrap().0, "503");
        assert!(get("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}").is_err());
        assert!(get("").is_err());
        let chunked = |s: &str| get(&format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{s}"));
        assert_eq!(chunked("3\r\n[1,\r\nA;x\r\n2,3,4,5,6]\r\n0\r\n\r\n").unwrap().1, "[1,2,3,4,5,6]");
        assert!(chunked("5\r\n{}").is_err() && chunked("zz\r\n{}").is_err() && chunked("").is_err());
    }
}
