//! The decisions of `decide`, ported from `cloudflare-dns-reconcile-test.py`
//! (the seven assertions, plus the detail strings the program prints).

use dnsreconcile::{decide, Action};
use serde_json::json;

fn foreign() -> Vec<serde_json::Value> {
    vec![json!("foreign.cfargotunnel.com")]
}

fn d(ex: &[serde_json::Value]) -> (Action, String) {
    decide(ex, "h", "CNAME", "t.cfargotunnel.com", true, &foreign()).unwrap()
}

#[test]
fn create_when_none() {
    assert_eq!(d(&[]).0, Action::Create);
    assert_eq!(d(&[]).1, "CNAME -> t.cfargotunnel.com (proxied=True)");
}

#[test]
fn ok_when_equal() {
    let ex = vec![json!({"content": "t.cfargotunnel.com", "proxied": true})];
    assert_eq!(d(&ex).0, Action::Ok);
}

#[test]
fn update_when_proxied_differs() {
    let ex = vec![json!({"content": "t.cfargotunnel.com", "proxied": false})];
    let (a, detail) = d(&ex);
    assert_eq!(a, Action::Update);
    assert_eq!(
        detail,
        "t.cfargotunnel.com|False -> t.cfargotunnel.com|True"
    );
}

#[test]
fn update_when_content_differs() {
    let ex = vec![json!({"content": "old.cfargotunnel.com", "proxied": true})];
    assert_eq!(d(&ex).0, Action::Update);
}

#[test]
fn foreign_when_content_is_a_foreign_tunnel() {
    let ex = vec![json!({"content": "foreign.cfargotunnel.com", "proxied": true})];
    let (a, detail) = d(&ex);
    assert_eq!(a, Action::Foreign);
    assert_eq!(detail, "foreign.cfargotunnel.com");
}

#[test]
fn ambiguous_when_more_than_one() {
    let ex = vec![
        json!({"content": "a", "proxied": true}),
        json!({"content": "b", "proxied": true}),
    ];
    let (a, detail) = d(&ex);
    assert_eq!(a, Action::Ambiguous);
    assert_eq!(detail, "2 existing CNAME records");
}

#[test]
fn ok_for_an_a_record() {
    let ex = vec![json!({"content": "192.0.2.3", "proxied": false})];
    let (a, _) = decide(&ex, "h", "A", "192.0.2.3", false, &foreign()).unwrap();
    assert_eq!(a, Action::Ok);
}

#[test]
fn update_detail_names_a_missing_proxied_as_none() {
    // Python: `cur.get("proxied")` is None when the key is absent, and
    // `%s` of it is "None"; `bool(None)` is False, so a wanted proxied
    // record with the right content is an update.
    let ex = vec![json!({"content": "t.cfargotunnel.com"})];
    let (a, detail) = d(&ex);
    assert_eq!(a, Action::Update);
    assert_eq!(detail, "t.cfargotunnel.com|None -> t.cfargotunnel.com|True");
}

#[test]
fn foreign_is_checked_before_ok() {
    // A record that already points at a foreign tunnel is foreign even when
    // it matches the wanted content and proxied flag.
    let ex = vec![json!({"content": "foreign.cfargotunnel.com", "proxied": true})];
    let (a, _) = decide(
        &ex,
        "h",
        "CNAME",
        "foreign.cfargotunnel.com",
        true,
        &foreign(),
    )
    .unwrap();
    assert_eq!(a, Action::Foreign);
}
