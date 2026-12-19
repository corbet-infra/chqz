//! The HTTPS path: the one the production run uses (the default base is an
//! `https://` URL). A fake API served over TLS with a self-signed
//! certificate on 127.0.0.1; nothing else is contacted.

mod common;

use common::*;
use dnsreconcile::{reconcile, Cf};
use std::sync::{Arc, Mutex};

/// With the built-in trust roots (what `Cf::new` and the binary use) a
/// self-signed server is refused with a per-run failure that names the
/// certificate, never a panic. A client built without any root certificates
/// panicked at the first handshake ("WebPki is disabled"), so every real run
/// died with exit 101.
#[test]
fn default_roots_refuse_an_untrusted_server_without_panicking() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let (cert, key) = self_signed();
    let base = serve_tls(Arc::clone(&fake), cert, key);
    let cf = Cf::new("test-token".to_string(), base);
    let out = reconcile(&records_json(), "test-token", true, &cf);
    assert_eq!(out.rc, 1);
    let fatal = out.fatal.expect("the zone lookup fails").0;
    assert!(fatal.starts_with("GET /zones -> "), "{fatal}");
    assert!(
        fatal.to_ascii_lowercase().contains("cert"),
        "the failure should name the certificate: {fatal}"
    );
    assert!(
        fake.lock().unwrap().log.is_empty(),
        "no request got through"
    );
}

/// With the server's certificate trusted, a whole run goes through TLS
/// (handshake, request bodies, replies) exactly as over plain HTTP.
#[test]
fn a_full_run_over_tls_with_a_trusted_root() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let (cert, key) = self_signed();
    let base = serve_tls(Arc::clone(&fake), cert.clone(), key);
    let cf = Cf::with_root_certs("test-token".to_string(), base, vec![cert]);
    let out = reconcile(&records_json(), "test-token", true, &cf);
    assert!(out.fatal.is_none(), "{:?}", out.fatal.map(|f| f.0));
    assert_eq!(out.rc, 0);
    assert_eq!(
        out.lines.last().map(String::as_str),
        Some("cloudflare-dns-reconcile: 4 name(s), 4 change(s), rc=0")
    );
    let f = fake.lock().unwrap();
    assert_eq!(f.log.iter().filter(|r| r.method == "POST").count(), 4);
    assert_eq!(f.snapshot().len(), 4);
}
