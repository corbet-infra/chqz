//! The reconcile loop against a fake Cloudflare API on `127.0.0.1` (no real
//! API is ever contacted): state model, request log, failure injection.
//! Fixtures are synthetic (`example.org`, documentation addresses).

use dnsreconcile::{reconcile, Cf};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq)]
struct Record {
    id: String,
    typ: String,
    name: String,
    content: String,
    proxied: bool,
}

#[derive(Clone, Debug)]
struct Req {
    method: String,
    path: String,
    query: String,
    body: String,
}

struct Fake {
    zone_id: String,
    zone_name: String,
    records: BTreeMap<(String, String), Vec<Record>>,
    log: Vec<Req>,
    fail: Option<Fail>,
    next_id: u32,
}

#[derive(Clone, Debug, PartialEq)]
enum Fail {
    Http500(String),      // substring of the path
    SuccessFalse(String), // substring of the path
    Malformed(String),    // substring of the path
    Reset(String),        // substring of the path: drop the connection
}

impl Fake {
    fn new() -> Self {
        Fake {
            zone_id: "zone0123456789abcdef0123456789ab".to_string(),
            zone_name: "example.org".to_string(),
            records: BTreeMap::new(),
            log: Vec::new(),
            fail: None,
            next_id: 1,
        }
    }
    fn add(&mut self, typ: &str, name: &str, content: &str, proxied: bool) -> String {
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
    fn snapshot(&self) -> Vec<(String, String, String, bool)> {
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

fn records_json() -> Value {
    json!({
        "zone": "example.org",
        "tunnel": "tunnel0.cfargotunnel.com",
        "foreign": ["foreign0.cfargotunnel.com"],
        "cnames": ["app.example.org", "docs.example.org"],
        "a": {
            "mgmt.example.org": "192.0.2.23",
            "nas.example.org": "192.0.2.6"
        }
    })
}

fn serve(fake: Arc<Mutex<Fake>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || handle(&mut stream, &fake));
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn handle(stream: &mut std::net::TcpStream, fake: &Arc<Mutex<Fake>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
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
    match &fail {
        Some(Fail::Http500(sub)) if hit(sub) => {
            let body = "{}";
            let _ = write!(stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            return;
        }
        Some(Fail::SuccessFalse(sub)) if hit(sub) => {
            let body =
                r#"{"success":false,"errors":[{"code":1000,"message":"synthetic failure"}]}"#;
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            return;
        }
        Some(Fail::Malformed(sub)) if hit(sub) => {
            let body = "this is not json";
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            return;
        }
        Some(Fail::Reset(sub)) if hit(sub) => {
            drop(f);
            // RST: set a zero linger and close.
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let linger = libc_linger();
                unsafe {
                    libc_setsockopt(stream.as_raw_fd(), linger);
                }
            }
            return;
        }
        _ => {}
    }
    let reply = route(&mut f, &method, &path, &query, &body);
    let body = reply.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
}

#[cfg(unix)]
fn libc_linger() -> (i32, i32) {
    (1, 0)
}
#[cfg(unix)]
unsafe fn libc_setsockopt(fd: i32, linger: (i32, i32)) {
    // SOL_SOCKET=1, SO_LINGER=13 on Linux; struct linger { int l_onoff, l_linger }.
    extern "C" {
        fn setsockopt(sockfd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32)
            -> i32;
    }
    let bytes: [u8; 8] = [
        linger.0.to_le_bytes()[0],
        linger.0.to_le_bytes()[1],
        linger.0.to_le_bytes()[2],
        linger.0.to_le_bytes()[3],
        linger.1.to_le_bytes()[0],
        linger.1.to_le_bytes()[1],
        linger.1.to_le_bytes()[2],
        linger.1.to_le_bytes()[3],
    ];
    unsafe {
        setsockopt(fd, 1, 13, bytes.as_ptr(), 8);
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn route(f: &mut Fake, method: &str, path: &str, query: &str, body: &str) -> Value {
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

fn run(_fake: &Arc<Mutex<Fake>>, base: &str, rec: &Value, yes: bool) -> (Vec<String>, i32) {
    let cf = Cf::new("test-token".to_string(), base.to_string());
    let out = reconcile(rec, "test-token", yes, &cf);
    assert!(out.fatal.is_none(), "fatal: {:?}", out.fatal.map(|f| f.0));
    (out.lines, out.rc)
}

fn seed_equal(f: &mut Fake) {
    f.add("CNAME", "app.example.org", "tunnel0.cfargotunnel.com", true);
    f.add(
        "CNAME",
        "docs.example.org",
        "tunnel0.cfargotunnel.com",
        true,
    );
    f.add("A", "mgmt.example.org", "192.0.2.23", false);
    f.add("A", "nas.example.org", "192.0.2.6", false);
}

#[test]
fn empty_zone_creates_all_with_yes() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 0);
    assert_eq!(
        lines,
        vec![
            "[app.example.org] CREATE CNAME -> tunnel0.cfargotunnel.com (proxied=True)",
            "[docs.example.org] CREATE CNAME -> tunnel0.cfargotunnel.com (proxied=True)",
            "[mgmt.example.org] CREATE A -> 192.0.2.23 (proxied=False)",
            "[nas.example.org] CREATE A -> 192.0.2.6 (proxied=False)",
            "cloudflare-dns-reconcile: 4 name(s), 4 change(s), rc=0",
        ]
    );
    let f = fake.lock().unwrap();
    assert_eq!(f.log.iter().filter(|r| r.method == "POST").count(), 4);
    assert_eq!(f.snapshot().len(), 4);
}

#[test]
fn dry_run_writes_nothing() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), false);
    assert_eq!(rc, 0);
    assert!(lines[0].contains("WOULD CREATE"), "{lines:?}");
    assert!(lines[0].ends_with("(dry run)"));
    assert_eq!(
        lines[4],
        "cloudflare-dns-reconcile: 4 name(s), 4 change(s) (dry run, nothing written), rc=0"
    );
    let f = fake.lock().unwrap();
    assert!(f.records.is_empty());
    assert!(f.log.iter().all(|r| r.method == "GET"));
}

#[test]
fn equal_zone_is_all_ok_and_writes_nothing() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        seed_equal(&mut f);
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 0);
    assert_eq!(
        lines,
        vec![
            "[app.example.org] ok",
            "[docs.example.org] ok",
            "[mgmt.example.org] ok",
            "[nas.example.org] ok",
            "cloudflare-dns-reconcile: 4 name(s), 0 change(s), rc=0",
        ]
    );
    let f = fake.lock().unwrap();
    assert!(f.log.iter().all(|r| r.method == "GET"), "{:?}", f.log);
}

#[test]
fn updates_wrong_records() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        f.add(
            "CNAME",
            "app.example.org",
            "tunnel0.cfargotunnel.com",
            false,
        );
        f.add(
            "CNAME",
            "docs.example.org",
            "tunnel0.cfargotunnel.com",
            true,
        );
        f.add("A", "mgmt.example.org", "192.0.2.99", false);
        f.add("A", "nas.example.org", "192.0.2.6", false);
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 0);
    assert_eq!(
        lines[0],
        "[app.example.org] UPDATE tunnel0.cfargotunnel.com|False -> tunnel0.cfargotunnel.com|True"
    );
    assert_eq!(
        lines[2],
        "[mgmt.example.org] UPDATE 192.0.2.99|False -> 192.0.2.23|False"
    );
    assert_eq!(
        lines[4],
        "cloudflare-dns-reconcile: 4 name(s), 2 change(s), rc=0"
    );
    let f = fake.lock().unwrap();
    let puts: Vec<&Req> = f.log.iter().filter(|r| r.method == "PUT").collect();
    assert_eq!(puts.len(), 2);
    assert_eq!(
        f.snapshot(),
        vec![
            (
                "app.example.org".into(),
                "CNAME".into(),
                "tunnel0.cfargotunnel.com".into(),
                true
            ),
            (
                "docs.example.org".into(),
                "CNAME".into(),
                "tunnel0.cfargotunnel.com".into(),
                true
            ),
            (
                "mgmt.example.org".into(),
                "A".into(),
                "192.0.2.23".into(),
                false
            ),
            (
                "nas.example.org".into(),
                "A".into(),
                "192.0.2.6".into(),
                false
            ),
        ]
    );
}

#[test]
fn foreign_record_is_left_alone() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        f.add(
            "CNAME",
            "app.example.org",
            "foreign0.cfargotunnel.com",
            true,
        );
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 0);
    assert_eq!(
        lines[0],
        "[app.example.org] FOREIGN-OWNED (foreign0.cfargotunnel.com): another workspace owns this record, not touching"
    );
    let f = fake.lock().unwrap();
    assert_eq!(f.snapshot()[0].2, "foreign0.cfargotunnel.com");
    assert!(f
        .log
        .iter()
        .all(|r| r.method == "GET" || r.method == "POST" && !r.body.contains("app.example.org")));
}

#[test]
fn ambiguous_name_is_refused() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        f.add("CNAME", "app.example.org", "tunnel0.cfargotunnel.com", true);
        f.add("CNAME", "app.example.org", "other.cfargotunnel.com", true);
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 1);
    assert_eq!(
        lines[0],
        "[app.example.org] AMBIGUOUS: 2 existing CNAME records; refusing to touch an arbitrary one"
    );
    assert_eq!(
        lines[4],
        "cloudflare-dns-reconcile: 4 name(s), 3 change(s), rc=1"
    );
    let f = fake.lock().unwrap();
    assert_eq!(
        f.snapshot()
            .into_iter()
            .filter(|s| s.0 == "app.example.org")
            .count(),
        2
    );
}

#[test]
fn http500_is_a_per_name_failure() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        f.fail = Some(Fail::Http500("docs.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 1);
    assert_eq!(
        lines[1],
        "[docs.example.org] FAILED: GET /zones/zone0123456789abcdef0123456789ab/dns_records -> HTTP 500"
    );
    assert_eq!(
        lines[4],
        "cloudflare-dns-reconcile: 4 name(s), 3 change(s), rc=1"
    );
}

#[test]
fn success_false_is_a_per_name_failure() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        f.fail = Some(Fail::SuccessFalse("nas.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 1);
    assert_eq!(
        lines[3],
        "[nas.example.org] FAILED: GET /zones/zone0123456789abcdef0123456789ab/dns_records -> API error"
    );
}

#[test]
fn query_string_order_is_name_then_type() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let _ = run(&fake, &base, &records_json(), false);
    let f = fake.lock().unwrap();
    assert_eq!(f.log[0].path, "/zones");
    assert_eq!(f.log[0].query, "name=example.org");
    assert_eq!(f.log[1].query, "name=app.example.org&type=CNAME");
    assert_eq!(f.log[2].query, "name=docs.example.org&type=CNAME");
    assert_eq!(f.log[3].query, "name=mgmt.example.org&type=A");
}

#[test]
fn no_scenario_issues_a_delete() {
    // Every scenario above asserts on the same fake type; run the writes
    // once more and check the log of the whole run.
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let _ = run(&fake, &base, &records_json(), true);
    let f = fake.lock().unwrap();
    assert!(f.log.iter().all(|r| r.method != "DELETE"), "{:?}", f.log);
    for r in &f.log {
        assert!(matches!(r.method.as_str(), "GET" | "POST" | "PUT"), "{r:?}");
    }
}

#[test]
fn empty_token_is_refused_before_any_call() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let cf = Cf::new(String::new(), base);
    let out = reconcile(&records_json(), "  ", true, &cf);
    assert_eq!(out.rc, 1);
    let f = fake.lock().unwrap();
    assert!(f.log.is_empty());
}

#[test]
fn malformed_json_aborts_like_the_old_program() {
    // The old program stopped here with an uncaught JSONDecodeError: the
    // lines printed before the fault stand, exit 1, nothing further runs.
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        seed_equal(&mut f);
        f.fail = Some(Fail::Malformed("docs.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let cf = Cf::new("test-token".to_string(), base);
    let out = reconcile(&records_json(), "test-token", true, &cf);
    assert_eq!(out.rc, 1);
    assert_eq!(out.lines, vec!["[app.example.org] ok"]);
    let f = fake.lock().unwrap();
    assert_eq!(f.log.len(), 3);
}

#[test]
fn connection_reset_aborts_like_the_old_program() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        seed_equal(&mut f);
        f.fail = Some(Fail::Reset("docs.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let cf = Cf::new("test-token".to_string(), base);
    let out = reconcile(&records_json(), "test-token", true, &cf);
    assert_eq!(out.rc, 1);
    assert_eq!(out.lines, vec!["[app.example.org] ok"]);
}

#[test]
fn missing_zone_is_a_lookup_failure() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let mut rec = records_json();
    rec["zone"] = json!("absent.example.org");
    let cf = Cf::new("test-token".to_string(), base);
    let out = reconcile(&rec, "test-token", true, &cf);
    assert_eq!(out.rc, 1);
    assert_eq!(
        out.fatal.map(|f| f.0),
        Some("zone lookup failed (token scope?)".to_string())
    );
}
