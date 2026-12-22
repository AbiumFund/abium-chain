//! Minimal JSON-RPC client over plain HTTP. Used by the command line and by full nodes that follow the network.
//!
//! There is no TLS on purpose: nothing received here is trusted. Blocks carry the signatures of the validators and are
//! fully verified, and transactions are signed by their senders.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Upper limit for one response.
const MAX_RESPONSE: u64 = 32 << 20;

pub fn call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let rest = url.strip_prefix("http://").ok_or("only http:// addresses are supported")?;
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".into()),
    };
    let target = if host.contains(':') { host.to_string() } else { format!("{host}:80") };
    let addr = target.to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.next().ok_or(format!("{host}: no address"))?;
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| format!("{host}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    s.set_write_timeout(Some(Duration::from_secs(15))).ok();
    write!(s, "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: abium/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        env!("CARGO_PKG_VERSION"), body.len()).map_err(|e| e.to_string())?;
    let (status, body) = read_response(s).map_err(|e| format!("{host}: {e}"))?;
    if status != "200" {
        return Err(format!("{host}: HTTP {status}"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("{host}: {e}"))?;
    match v.get("error") {
        Some(e) => Err(e["message"].as_str().unwrap_or("error").to_string()),
        None => Ok(v["result"].clone()),
    }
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
