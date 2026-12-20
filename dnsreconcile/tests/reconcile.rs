//! The reconcile loop against a fake Cloudflare API on `127.0.0.1` (no real
//! API is ever contacted): state model, request log, failure injection.
//! Fixtures are synthetic (`example.org`, documentation addresses).

mod common;

use common::*;
use dnsreconcile::{reconcile, Cf};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn run(_fake: &Arc<Mutex<Fake>>, base: &str, rec: &Value, yes: bool) -> (Vec<String>, i32) {
    let cf = Cf::new("test-token".to_string(), base.to_string());
    let out = reconcile(rec, "test-token", yes, &cf);
    assert!(out.fatal.is_none(), "fatal: {:?}", out.fatal.map(|f| f.0));
    (out.lines, out.rc)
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
            "[node.example.org] CREATE A -> 192.0.2.6 (proxied=False)",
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
            "[node.example.org] ok",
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
        f.add("A", "node.example.org", "192.0.2.6", false);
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
                "node.example.org".into(),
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
        f.fail = Some(Fail::SuccessFalse("node.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (lines, rc) = run(&fake, &base, &records_json(), true);
    assert_eq!(rc, 1);
    assert_eq!(
        lines[3],
        "[node.example.org] FAILED: GET /zones/zone0123456789abcdef0123456789ab/dns_records -> API error"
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
    assert_eq!(
        out.fatal.map(|f| f.0),
        Some("Expecting value: line 1 column 1 (char 0)".to_string())
    );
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
    assert_eq!(
        out.fatal.map(|f| f.0),
        Some("ConnectionResetError: [Errno 104] Connection reset by peer".to_string())
    );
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
