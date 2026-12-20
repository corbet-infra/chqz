//! Shared by the integration tests: a fake Cloudflare API (state model,
//! request log, failure injection) served over plain HTTP or over TLS on
//! 127.0.0.1. No real API is ever contacted; fixtures are synthetic
//! (`example.org`, documentation addresses).
#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub id: String,
    pub typ: String,
    pub name: String,
    pub content: String,
    pub proxied: bool,
}

#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
}

pub struct Fake {
    pub zone_id: String,
    pub zone_name: String,
    pub records: BTreeMap<(String, String), Vec<Record>>,
    pub log: Vec<Req>,
    pub fail: Option<Fail>,
    pub next_id: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fail {
    Http500(String),      // substring of the path
    SuccessFalse(String), // substring of the path
    Malformed(String),    // substring of the path
    Reset(String),        // substring of the path: drop the connection
}

impl Fake {
    pub fn new() -> Self {
        Fake {
            zone_id: "zone0123456789abcdef0123456789ab".to_string(),
            zone_name: "example.org".to_string(),
            records: BTreeMap::new(),
            log: Vec::new(),
            fail: None,
            next_id: 1,
        }
    }
    pub fn add(&mut self, typ: &str, name: &str, content: &str, proxied: bool) -> String {
        let id = format!("rec{:04}", self.next_id);
        self.next_id += 1;
        self.records
            .entry((name.to_string(), typ.to_string()))
            .or_default()
            .push(Record {
                id: id.clone(),
                typ: typ.to_string(),
                name: name.to_string(),
                content: content.to_string(),
                proxied,
            });
        id
    }
    pub fn snapshot(&self) -> Vec<(String, String, String, bool)> {
        let mut v: Vec<(String, String, String, bool)> = self
            .records
            .values()
            .flatten()
            .map(|r| (r.name.clone(), r.typ.clone(), r.content.clone(), r.proxied))
            .collect();
        v.sort();
        v
    }
}

pub fn records_json() -> Value {
    json!({
        "zone": "example.org",
        "tunnel": "tunnel0.cfargotunnel.com",
        "foreign": ["foreign0.cfargotunnel.com"],
        "cnames": ["app.example.org", "docs.example.org"],
        "a": {
            "mgmt.example.org": "192.0.2.23",
            "node.example.org": "192.0.2.6"
        }
    })
}

/// Serve the fake over plain HTTP on 127.0.0.1; returns the base URL.
pub fn serve(fake: Arc<Mutex<Fake>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                handle(&mut stream, &fake, |s: &mut TcpStream| {
                    // RST instead of FIN: a zero linger, then close.
                    let _ = socket2::SockRef::from(&*s).set_linger(Some(Duration::ZERO));
                });
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// A self-signed certificate for 127.0.0.1: `(certificate DER, private key DER)`.
pub fn self_signed() -> (Vec<u8>, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("cert");
    (ck.cert.der().to_vec(), ck.signing_key.serialize_der())
}

/// Serve the fake over TLS (the given self-signed certificate) on 127.0.0.1;
/// returns the base URL. A reset injection just drops the connection.
#[allow(deprecated)] // the `ring` backend's only constructor; see `ring_provider` in the library
pub fn serve_tls(fake: Arc<Mutex<Fake>>, cert_der: Vec<u8>, key_der: Vec<u8>) -> String {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::try_from(key_der).expect("key"),
        )
        .expect("server config");
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let fake = Arc::clone(&fake);
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let conn = rustls::ServerConnection::new(config).expect("conn");
                let mut tls = rustls::StreamOwned::new(conn, stream);
                handle(&mut tls, &fake, |_| {});
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    format!("https://127.0.0.1:{port}")
}

/// One request/response on a stream (plain or TLS). `on_reset` runs when the
/// fake is told to drop the connection for the path.
pub fn handle<S: Read + Write>(
    stream: &mut S,
    fake: &Arc<Mutex<Fake>>,
    on_reset: impl FnOnce(&mut S),
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    // Read headers, then the body by Content-Length.
    let header_end;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(p) = find(&buf, b"\r\n\r\n") {
                    header_end = p + 4;
                    break;
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let content_length: usize = head
        .lines()
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(
        &buf[header_end..header_end + content_length.min(buf.len() - header_end)],
    )
    .to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut f = fake.lock().expect("lock");
    f.log.push(Req {
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        body: body.clone(),
    });
    // Failure injection, before any state change.
    let fail = f.fail.clone();
    let hit = |sub: &str| path.contains(sub) || target.contains(sub);
    let canned = |status: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let reply = match &fail {
        Some(Fail::Http500(sub)) if hit(sub) => canned("500 Internal Server Error", "{}"),
        Some(Fail::SuccessFalse(sub)) if hit(sub) => canned(
            "200 OK",
            r#"{"success":false,"errors":[{"code":1000,"message":"synthetic failure"}]}"#,
        ),
        Some(Fail::Malformed(sub)) if hit(sub) => canned("200 OK", "this is not json"),
        Some(Fail::Reset(sub)) if hit(sub) => {
            drop(f);
            on_reset(stream);
            return;
        }
        _ => canned(
            "200 OK",
            &route(&mut f, &method, &path, &query, &body).to_string(),
        ),
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn route(f: &mut Fake, method: &str, path: &str, query: &str, body: &str) -> Value {
    let ok =
        |result: Value| json!({"success": true, "errors": [], "messages": [], "result": result});
    let q: BTreeMap<String, String> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect();
    if method == "GET" && path == "/zones" {
        if q.get("name").map(String::as_str) == Some(f.zone_name.as_str()) {
            return ok(json!([{"id": f.zone_id, "name": f.zone_name}]));
        }
        return ok(json!([]));
    }
    let rest = format!("/zones/{}/dns_records", f.zone_id);
    if method == "GET" && path == rest {
        let name = q.get("name").cloned().unwrap_or_default();
        let typ = q.get("type").cloned().unwrap_or_default();
        let recs = f.records.get(&(name, typ)).cloned().unwrap_or_default();
        let arr: Vec<Value> = recs
            .iter()
            .map(|r| {
                json!({
                    "id": r.id, "type": r.typ, "name": r.name,
                    "content": r.content, "proxied": r.proxied, "ttl": 1
                })
            })
            .collect();
        return ok(Value::Array(arr));
    }
    if method == "POST" && path == rest {
        let b: Value = serde_json::from_str(body).expect("valid body");
        let name = b["name"].as_str().unwrap().to_string();
        let typ = b["type"].as_str().unwrap().to_string();
        let content = b["content"].as_str().unwrap().to_string();
        let proxied = b["proxied"].as_bool().unwrap_or(false);
        let id = f.add(&typ, &name, &content, proxied);
        return ok(json!({"id": id}));
    }
    if method == "PUT" && path.starts_with(&format!("{rest}/")) {
        let rid = &path[rest.len() + 1..];
        let b: Value = serde_json::from_str(body).expect("valid body");
        for recs in f.records.values_mut() {
            for r in recs.iter_mut() {
                if r.id == rid {
                    r.content = b["content"].as_str().unwrap_or(&r.content).to_string();
                    r.proxied = b["proxied"].as_bool().unwrap_or(r.proxied);
                    return ok(json!({"id": rid}));
                }
            }
        }
        return json!({"success": false, "errors": [{"code": 81044, "message": "record not found"}]});
    }
    json!({"success": false, "errors": [{"code": 7000, "message": "no such route"}], "result": null})
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
pub fn seed_equal(f: &mut Fake) {
    f.add("CNAME", "app.example.org", "tunnel0.cfargotunnel.com", true);
    f.add(
        "CNAME",
        "docs.example.org",
        "tunnel0.cfargotunnel.com",
        true,
    );
    f.add("A", "mgmt.example.org", "192.0.2.23", false);
    f.add("A", "node.example.org", "192.0.2.6", false);
}
