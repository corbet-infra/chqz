//! Reconcile the Cloudflare DNS records of one zone with a declared set.
//!
//! ```text
//! dnsreconcile --records records.json --token-file FILE [--yes]
//! ```
//!
//! `records.json` declares the zone, the tunnel target (`<id>.cfargotunnel.com`),
//! the tunnel targets another workspace owns (`foreign`), the hostnames that
//! take a proxied `CNAME` to the tunnel (`cnames`) and the unproxied `A`
//! records (`a`, a map of hostname to address):
//!
//! ```json
//! {
//!   "zone": "example.org",
//!   "tunnel": "01234567-89ab-cdef-0123-456789abcdef.cfargotunnel.com",
//!   "foreign": ["fedcba98-7654-3210-fedc-ba9876543210.cfargotunnel.com"],
//!   "cnames": ["app.example.org"],
//!   "a": {"mgmt.example.org": "192.0.2.23"}
//! }
//! ```
//!
//! The semantics are UPSERT ONLY, never a delete: a record whose content is a
//! foreign tunnel is left alone; more than one existing record of the type is
//! an ambiguity and is refused for that name. Without `--yes` the program only
//! reports what it would create or change (the dry run). Exit 1 when any name
//! failed. The token is read from a file and never printed.
//!
//! This is a byte-equal port of the former Python program
//! `cloudflare-dns-reconcile.py`: same flags, same output text, same exit
//! codes, including where the old program stopped (a malformed JSON body or a
//! dropped connection abort the run, as an uncaught exception did there).

use serde_json::{Map, Value};
use std::time::Duration;

/// The API base the program talks to. `DNSRECONCILE_API_BASE` replaces it
/// (test-only hook, the counterpart of overriding the Python `CF` constant).
pub const CF: &str = "https://api.cloudflare.com/client/v4";

/// The name the program prints in its last line and its usage.
pub const PROG: &str = "cloudflare-dns-reconcile";

// ---------------------------------------------------------------------------
// decide(): the pure decision, ported from the Python `decide`.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Ok,
    Create,
    Update,
    Foreign,
    Ambiguous,
}

impl Action {
    /// The word the program brackets, as Python printed it (`act.upper()`).
    pub fn upper(self) -> &'static str {
        match self {
            Action::Ok => "OK",
            Action::Create => "CREATE",
            Action::Update => "UPDATE",
            Action::Foreign => "FOREIGN",
            Action::Ambiguous => "AMBIGUOUS",
        }
    }
}

/// Python's `str()` of the values that can reach a detail string: booleans as
/// `True`/`False`, a missing value as `None`, numbers in their JSON spelling,
/// and a string as itself (the `%s` of a string is the string).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) => {
            // Python prints a list as `['a', 1]`; only reachable with a
            // malformed API reply, where the old program would have printed
            // the same. Best effort for the shapes a reply can carry.
            let items: Vec<String> = v
                .as_array()
                .expect("array")
                .iter()
                .map(|x| match x {
                    Value::String(s) => format!("'{s}'"),
                    other => py_str(other),
                })
                .collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(_) => {
            let items: Vec<String> = v
                .as_object()
                .expect("object")
                .iter()
                .map(|(k, x)| match x {
                    Value::String(s) => format!("'{k}': '{s}'"),
                    other => format!("'{k}': {}", py_str(other)),
                })
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// Python truthiness of a JSON value (`bool(cur.get("proxied"))`).
fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Port of the Python `decide(existing, name, typ, content, proxied, foreign)`
/// (the name is not used there either). Returns `(action, detail)`.
///
/// `existing` is the `result` list of the records lookup. A record without a
/// `content` key was a `KeyError` in Python, aborting the run; here it is
/// [`Fatal::MissingContent`], which the caller treats the same way.
pub fn decide(
    existing: &[Value],
    _name: &str,
    typ: &str,
    content: &str,
    proxied: bool,
    foreign: &[Value],
) -> Result<(Action, String), Fatal> {
    if existing.len() > 1 {
        return Ok((
            Action::Ambiguous,
            format!("{} existing {} records", existing.len(), typ),
        ));
    }
    if existing.is_empty() {
        return Ok((
            Action::Create,
            format!("{typ} -> {content} (proxied={})", py_bool(proxied)),
        ));
    }
    let cur = &existing[0];
    let cur_content = cur
        .get("content")
        .ok_or_else(|| Fatal::msg("'content'".to_string()))?;
    if foreign.iter().any(|f| f == cur_content) {
        return Ok((Action::Foreign, py_str(cur_content)));
    }
    let cur_proxied = cur.get("proxied");
    let cur_proxied_truthy = cur_proxied.is_some_and(py_truthy);
    if cur_content.as_str() == Some(content) && cur_proxied_truthy == proxied {
        return Ok((Action::Ok, String::new()));
    }
    let cur_proxied_str = cur_proxied.map_or_else(|| "None".to_string(), py_str);
    Ok((
        Action::Update,
        format!(
            "{}|{} -> {}|{}",
            py_str(cur_content),
            cur_proxied_str,
            content,
            py_bool(proxied)
        ),
    ))
}

fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

// ---------------------------------------------------------------------------
// Fatal: the cases where the old program stopped with an uncaught exception.
// The message names the Python exception type and detail, without a traceback
// (the traceback text carries the old file's path and line numbers, which a
// port cannot reproduce; the exit code and the work done before the stop are
// the same).
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Fatal(pub String);

impl Fatal {
    pub fn msg(s: String) -> Self {
        Fatal(s)
    }
}

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Fatal {}

// ---------------------------------------------------------------------------
// Cf: the API client, port of the Python `Cf.call`.
// ---------------------------------------------------------------------------

/// The failures of one API call that the old program turned into a per-name
/// `FAILED: <message>` line (HTTP error, `success != true`, transport error),
/// as opposed to [`Fatal`], which stopped the run.
#[derive(Debug)]
pub enum CfError {
    /// `GET /path -> HTTP 500` (the body is not read, as Python did not).
    Http(u16),
    /// `GET /path -> API error` (the reply's `success` is not `true`).
    Api,
    /// `GET /path -> <reason>` (a transport failure).
    Transport(String),
}

impl CfError {
    pub fn message(&self, method: &str, path: &str) -> String {
        match self {
            CfError::Http(code) => format!("{method} {path} -> HTTP {code}"),
            CfError::Api => format!("{method} {path} -> API error"),
            CfError::Transport(reason) => format!("{method} {path} -> {reason}"),
        }
    }
}

pub struct Cf {
    token: String,
    base: String,
    agent: ureq::Agent,
}

impl Cf {
    pub fn new(token: String, base: String) -> Self {
        // The process-wide rustls provider, with `ring` (see Cargo.toml). ureq
        // falls back to the aws-lc-rs provider this feature set does not
        // enable, so the default must be installed here.
        #[allow(deprecated)]
        let _ = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::ring::default_provider(),
        );
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(true)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Cf { token, base, agent }
    }

    /// Port of `Cf.call(method, path, body=None, query=None)`: builds the URL
    /// (query in the given order), sends the JSON body, returns `result`.
    pub fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, CallError> {
        let mut url = format!("{}{}", self.base, path);
        if let Some(q) = query {
            if !q.is_empty() {
                let encoded: Vec<String> = q
                    .iter()
                    .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
                    .collect();
                url.push('?');
                url.push_str(&encoded.join("&"));
            }
        }
        let bearer = format!("Bearer {}", self.token);
        let result = match (method, body) {
            ("GET", None) => self
                .agent
                .get(&url)
                .header("Authorization", &bearer)
                .header("Content-Type", "application/json")
                .call(),
            ("POST", Some(b)) => self
                .agent
                .post(&url)
                .header("Authorization", &bearer)
                .header("Content-Type", "application/json")
                .send(py_json_dumps(b)),
            ("PUT", Some(b)) => self
                .agent
                .put(&url)
                .header("Authorization", &bearer)
                .header("Content-Type", "application/json")
                .send(py_json_dumps(b)),
            _ => unreachable!("the reconciler only issues GET, POST and PUT"),
        };
        let mut resp = match result {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(code)) => return Err(CallError::Cf(CfError::Http(code))),
            Err(e) if is_reset(&e) => return Err(CallError::Fatal(reset_fatal())),
            Err(e) => return Err(CallError::Cf(CfError::Transport(transport_reason(&e)))),
        };
        // `out = json.load(r)`: a malformed body was an uncaught
        // JSONDecodeError in Python and stops the run.
        let text: String = match resp.body_mut().read_to_string() {
            Ok(t) => t,
            Err(e) => return Err(CallError::Fatal(Fatal::msg(transport_reason(&e)))),
        };
        let out: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return Err(CallError::Fatal(Fatal::msg(json_error(&e)))),
        };
        if out.get("success") != Some(&Value::Bool(true)) {
            return Err(CallError::Cf(CfError::Api));
        }
        match out.get("result") {
            Some(r) => Ok(r.clone()),
            None => Err(CallError::Fatal(Fatal::msg(
                "KeyError: 'result'".to_string(),
            ))),
        }
    }
}

/// A call failure is either a per-name `FAILED` ([`CfError`]) or a fatal stop
/// ([`Fatal`]).
#[derive(Debug)]
pub enum CallError {
    Cf(CfError),
    Fatal(Fatal),
}

impl CallError {
    /// The per-name `FAILED` message is built by the caller (it knows the
    /// method and path); this is only for completeness.
    pub fn message(&self, method: &str, path: &str) -> String {
        match self {
            CallError::Cf(e) => e.message(method, path),
            CallError::Fatal(f) => f.0.clone(),
        }
    }
}

/// The Python `e.reason` of a `URLError`, as faithfully as the OS lets us
/// name it: `[Errno N] <strerror>` for an `OSError` reason, the
/// `gaierror` string for a name failure.
fn transport_reason(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(code) => format!("HTTP {code}"),
        ureq::Error::HostNotFound => "[Errno -2] Name or service not known".to_string(),
        ureq::Error::Timeout(_) => "The read operation timed out".to_string(),
        ureq::Error::Io(io) => os_reason(io),
        ureq::Error::BadUri(uri) => uri.clone(),
        other => format!("{other}"),
    }
}

fn os_reason(io: &std::io::Error) -> String {
    match io.raw_os_error() {
        Some(code) => {
            // `strerror` in the C locale spelling Python prints. The Rust
            // std message appends " (os error N)", so only the part before
            // it is the strerror text Python prints.
            let full = io.to_string();
            let text: &str = match full.rsplit_once(" (os error ") {
                Some((head, _)) => head,
                None => &full,
            };
            format!("[Errno {code}] {text}")
        }
        None => format!("{io}"),
    }
}

/// Does this transport failure mean the connection was reset by the peer?
/// Python raises that as an uncaught `ConnectionResetError` while reading
/// the status line (not a `URLError`), so the run stops there; a refused
/// connection while connecting is a `URLError` and a per-name failure.
fn is_reset(e: &ureq::Error) -> bool {
    match e {
        ureq::Error::Io(io) => io.raw_os_error() == Some(104),
        _ => false,
    }
}

/// The fatal text for a reset, naming the Python exception.
fn reset_fatal() -> Fatal {
    Fatal::msg("ConnectionResetError: [Errno 104] Connection reset by peer".to_string())
}

/// The Python `json.decoder.JSONDecodeError` message for a malformed body.
/// serde_json's own messages differ in wording, so the common shapes are
/// named after the Python decoder's.
fn json_error(e: &serde_json::Error) -> String {
    let msg = e.to_string();
    // serde_json ends its messages with " at line L column C".
    let (core, linecol) = match msg.rsplit_once(" at line ") {
        Some((c, lc)) => (c, lc),
        None => (msg.as_str(), ""),
    };
    let mapped = if core.starts_with("expected value") || core.starts_with("expected ident") {
        // `expected ident` is serde_json's name for a bare word where a
        // value was expected (`this is not json`); Python says the same
        // `Expecting value` at the same position.
        "Expecting value".to_string()
    } else if core.starts_with("expected `,` or `}`") || core.starts_with("expected `,` or `]`") {
        "Expecting ',' delimiter".to_string()
    } else if core.starts_with("expected `:`") {
        "Expecting ':' delimiter".to_string()
    } else if core.starts_with("key must be a string") {
        "Expecting property name enclosed in double quotes".to_string()
    } else if core.starts_with("trailing characters") {
        "Extra data".to_string()
    } else if core.starts_with("EOF while parsing") {
        "Expecting value".to_string()
    } else if core.starts_with("control character") {
        "Invalid control character at".to_string()
    } else {
        core.to_string()
    };
    // Python: `Expecting value: line 1 column 1 (char 0)`.
    if let Some((line, col)) = linecol.split_once(" column ") {
        let col_no: usize = col.trim().parse().unwrap_or(1);
        let line_no: usize = line.trim().parse().unwrap_or(1);
        // serde_json columns are 1-based exactly like Python's for the first
        // character; the char offset is only exact on a single line, which is
        // the shape of an API reply.
        let ch = col_no.saturating_sub(1);
        format!("{mapped}: line {line_no} column {col_no} (char {ch})")
    } else {
        mapped
    }
}

// ---------------------------------------------------------------------------
// Python-compatible JSON writing and percent-encoding for the request bytes.
// ---------------------------------------------------------------------------

/// `json.dumps(body)` with Python's default separators (`", "` and `": "`)
/// and ASCII escaping (`ensure_ascii=True`), key order preserved.
pub fn py_json_dumps(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v);
    out
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_string(out, k);
                out.push_str(": ");
                write_value(out, val);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) > 0x7e => {
                // ensure_ascii: \uXXXX, with a surrogate pair above the BMP.
                let n = c as u32;
                if n > 0xffff {
                    let v = n - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                } else {
                    out.push_str(&format!("\\u{:04x}", n));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `urllib.parse.quote_plus`: alphanumerics and `_.-~` unchanged, a space as
/// `+`, everything else percent-encoded (UTF-8 bytes, upper-case hex).
pub fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// The request body of an upsert, in the Python dict's insertion order:
/// `{"type", "name", "content", "proxied", "ttl": 1}`.
pub fn record_body(typ: &str, name: &str, content: &str, proxied: bool) -> Value {
    let mut m = Map::new();
    m.insert("type".to_string(), Value::String(typ.to_string()));
    m.insert("name".to_string(), Value::String(name.to_string()));
    m.insert("content".to_string(), Value::String(content.to_string()));
    m.insert("proxied".to_string(), Value::Bool(proxied));
    m.insert("ttl".to_string(), Value::Number(1.into()));
    Value::Object(m)
}

// ---------------------------------------------------------------------------
// The records file and the run.
// ---------------------------------------------------------------------------

/// One wanted record: `(name, type, content, proxied)`.
pub type Want = (String, String, String, bool);

/// `want = [(h, "CNAME", rec["tunnel"], True) for h in rec["cnames"]]` plus
/// `[(h, "A", ip, False) for h, ip in sorted(rec["a"].items())]`. A missing
/// or mistyped key was a `KeyError`/`TypeError` in Python: [`Fatal`].
pub fn build_want(rec: &Value) -> Result<Vec<Want>, Fatal> {
    let zone = rec_key_str(rec, "zone")?;
    let _ = zone;
    let tunnel = rec_key_str(rec, "tunnel")?.to_string();
    let cnames = rec
        .get("cnames")
        .ok_or_else(|| Fatal::msg("KeyError: 'cnames'".to_string()))?;
    let cnames = cnames
        .as_array()
        .ok_or_else(|| Fatal::msg("TypeError: 'cnames' is not a list".to_string()))?;
    let mut want: Vec<Want> = Vec::new();
    for h in cnames {
        let h = h
            .as_str()
            .ok_or_else(|| Fatal::msg("TypeError: expected string".to_string()))?;
        want.push((h.to_string(), "CNAME".to_string(), tunnel.clone(), true));
    }
    let a = rec
        .get("a")
        .ok_or_else(|| Fatal::msg("KeyError: 'a'".to_string()))?;
    let a_obj = a
        .as_object()
        .ok_or_else(|| Fatal::msg("TypeError: 'a' is not a dict".to_string()))?;
    let mut sorted: Vec<(&String, &Value)> = a_obj.iter().collect();
    // Python sorts the (host, ip) pairs; the host keys are distinct, so this
    // is the key order (code-point order = UTF-8 byte order).
    sorted.sort_by(|x, y| x.0.cmp(y.0));
    for (h, ip) in sorted {
        let ip = ip
            .as_str()
            .ok_or_else(|| Fatal::msg("TypeError: expected string".to_string()))?;
        want.push((h.clone(), "A".to_string(), ip.to_string(), false));
    }
    Ok(want)
}

fn rec_key_str<'a>(rec: &'a Value, key: &str) -> Result<&'a str, Fatal> {
    let v = rec
        .get(key)
        .ok_or_else(|| Fatal::msg(format!("KeyError: '{key}'")))?;
    v.as_str()
        .ok_or_else(|| Fatal::msg(format!("TypeError: '{key}' is not a string")))
}

/// The zone name, for the lookup.
pub fn zone_of(rec: &Value) -> Result<String, Fatal> {
    Ok(rec_key_str(rec, "zone")?.to_string())
}

/// `rec.get("foreign", [])`: the list itself, whatever JSON values it holds
/// (the membership test in `decide` compares values).
pub fn foreign_of(rec: &Value) -> Vec<Value> {
    match rec.get("foreign") {
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
        None => Vec::new(),
    }
}

/// The outcome of a run: the lines to print (without their newlines), the
/// exit code, and a fatal stop if the old program would have stopped. On a
/// fatal stop the lines hold everything printed before it.
pub struct Outcome {
    pub lines: Vec<String>,
    pub rc: i32,
    pub fatal: Option<Fatal>,
}

/// The reconcile loop, without argument parsing or file reading. `cf` is the
/// API client; the caller decides the base URL (the default, or the
/// `DNSRECONCILE_API_BASE` override).
pub fn reconcile(rec: &Value, token: &str, yes: bool, cf: &Cf) -> Outcome {
    let mut out = Outcome {
        lines: Vec::new(),
        rc: 0,
        fatal: None,
    };
    if token.trim().is_empty() {
        // `sys.exit("empty API token")`: the caller prints it and exits 1.
        out.fatal = Some(Fatal::msg("empty API token".to_string()));
        out.rc = 1;
        return out;
    }
    let zone = match zone_of(rec) {
        Ok(z) => z,
        Err(f) => {
            out.fatal = Some(f);
            out.rc = 1;
            return out;
        }
    };
    let zones = match cf.call("GET", "/zones", None, Some(&[("name".to_string(), zone)])) {
        Ok(v) => v,
        Err(CallError::Cf(e)) => {
            // The zone lookup is outside the per-name loop: a failure there
            // was an uncaught RuntimeError in Python.
            out.fatal = Some(Fatal::msg(e.message("GET", "/zones")));
            out.rc = 1;
            return out;
        }
        Err(CallError::Fatal(f)) => {
            out.fatal = Some(f);
            out.rc = 1;
            return out;
        }
    };
    let zones_arr = match zones.as_array() {
        Some(a) => a.clone(),
        None => {
            out.fatal = Some(Fatal::msg(
                "TypeError: 'zone lookup' is not a list".to_string(),
            ));
            out.rc = 1;
            return out;
        }
    };
    if zones_arr.is_empty() {
        // `sys.exit("zone lookup failed (token scope?)")`.
        out.fatal = Some(Fatal::msg("zone lookup failed (token scope?)".to_string()));
        out.rc = 1;
        return out;
    }
    let zid = match zones_arr[0].get("id") {
        Some(id) => py_str(id),
        None => {
            out.fatal = Some(Fatal::msg("KeyError: 'id'".to_string()));
            out.rc = 1;
            return out;
        }
    };
    let want = match build_want(rec) {
        Ok(w) => w,
        Err(f) => {
            out.fatal = Some(f);
            out.rc = 1;
            return out;
        }
    };
    let foreign = foreign_of(rec);
    let mut rc = 0i32;
    let mut changes = 0usize;
    for (name, typ, content, proxied) in &want {
        let path = format!("/zones/{zid}/dns_records");
        let query = vec![
            ("name".to_string(), name.clone()),
            ("type".to_string(), typ.clone()),
        ];
        let ex = match cf.call("GET", &path, None, Some(&query)) {
            Ok(v) => v,
            Err(CallError::Cf(e)) => {
                out.lines
                    .push(format!("[{name}] FAILED: {}", e.message("GET", &path)));
                rc = 1;
                continue;
            }
            Err(CallError::Fatal(f)) => {
                out.fatal = Some(f);
                out.rc = 1;
                return out;
            }
        };
        let existing = match ex.as_array() {
            Some(a) => a.clone(),
            None => {
                out.fatal = Some(Fatal::msg("TypeError: 'result' is not a list".to_string()));
                out.rc = 1;
                return out;
            }
        };
        let (act, detail) = match decide(&existing, name, typ, content, *proxied, &foreign) {
            Ok(d) => d,
            Err(f) => {
                out.fatal = Some(f);
                out.rc = 1;
                return out;
            }
        };
        match act {
            Action::Create | Action::Update => {
                changes += 1;
                if yes {
                    let body = record_body(typ, name, content, *proxied);
                    let (method, wpath) = if act == Action::Create {
                        ("POST", path.clone())
                    } else {
                        let rid = match existing[0].get("id") {
                            Some(id) => py_str(id),
                            None => {
                                out.fatal = Some(Fatal::msg("KeyError: 'id'".to_string()));
                                out.rc = 1;
                                return out;
                            }
                        };
                        ("PUT", format!("/zones/{zid}/dns_records/{rid}"))
                    };
                    if let Err(e) = cf.call(method, &wpath, Some(&body), None) {
                        match e {
                            CallError::Cf(e) => {
                                out.lines
                                    .push(format!("[{name}] FAILED: {}", e.message(method, &wpath)));
                                rc = 1;
                                continue;
                            }
                            CallError::Fatal(f) => {
                                out.fatal = Some(f);
                                out.rc = 1;
                                return out;
                            }
                        }
                    }
                    out.lines.push(format!("[{name}] {} {detail}", act.upper()));
                } else {
                    out.lines.push(format!(
                        "[{name}] WOULD {} {detail} (dry run)",
                        act.upper()
                    ));
                }
            }
            Action::Ok => out.lines.push(format!("[{name}] ok")),
            Action::Foreign => out.lines.push(format!(
                "[{name}] FOREIGN-OWNED ({detail}): another workspace owns this record, not touching"
            )),
            Action::Ambiguous => {
                out.lines.push(format!(
                    "[{name}] AMBIGUOUS: {detail}; refusing to touch an arbitrary one"
                ));
                rc = 1;
            }
        }
    }
    let dry = if yes {
        ""
    } else {
        " (dry run, nothing written)"
    };
    out.lines.push(format!(
        "{PROG}: {} name(s), {changes} change(s){dry}, rc={rc}",
        want.len()
    ));
    out.rc = rc;
    out
}

/// Read a whole file as text, the way `open(path).read()` would (UTF-8;
/// Python's default encoding on this platform is UTF-8).
pub fn read_text(path: &str) -> Result<String, Fatal> {
    let bytes = std::fs::read(path).map_err(|e| Fatal::msg(file_error(&e, path)))?;
    String::from_utf8(bytes)
        .map_err(|_| Fatal::msg(format!("UnicodeDecodeError: '{path}' is not valid UTF-8")))
}

fn file_error(e: &std::io::Error, path: &str) -> String {
    match e.raw_os_error() {
        Some(2) => format!("FileNotFoundError: [Errno 2] No such file or directory: '{path}'"),
        Some(13) => format!("PermissionError: [Errno 13] Permission denied: '{path}'"),
        Some(21) => format!("IsADirectoryError: [Errno 21] Is a directory: '{path}'"),
        Some(code) => format!("OSError: [Errno {code}] {e}: '{path}'"),
        None => format!("OSError: {e}: '{path}'"),
    }
}

/// Parse the records file text (`json.load(open(...))`): a malformed file was
/// an uncaught JSONDecodeError there.
pub fn parse_records(text: &str) -> Result<Value, Fatal> {
    serde_json::from_str(text).map_err(|e| Fatal::msg(json_error(&e)))
}

/// The text a fatal stop reports (without a traceback: see [`Fatal`]).
pub fn fatal_text(f: &Fatal) -> String {
    f.0.clone()
}
