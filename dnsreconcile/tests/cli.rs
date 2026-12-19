//! The command itself: arguments, files, the exit code and what goes to
//! stdout and stderr, through the built binary against the fake API on
//! 127.0.0.1 (no real API is ever contacted).

mod common;

use common::*;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dnsreconcile-cli-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Run the binary; `base` (if any) is the API base, otherwise the variable
/// is removed (these tests never reach the network: each one stops before
/// the first call or points the base at a fake).
fn run(args: &[&str], base: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dnsreconcile"));
    cmd.args(args).env_remove("DNSRECONCILE_API_BASE");
    if let Some(b) = base {
        cmd.env("DNSRECONCILE_API_BASE", b);
    }
    cmd.output().expect("run dnsreconcile")
}

fn files(name: &str, records: &str, token: &str) -> (String, String) {
    let dir = scratch(name);
    let (r, t) = (dir.join("records.json"), dir.join("token"));
    std::fs::write(&r, records).unwrap();
    std::fs::write(&t, token).unwrap();
    (r.to_string_lossy().into(), t.to_string_lossy().into())
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The whole help text, as a snapshot: it is read in public, so a change to
/// it (a host, a namespace or a tool name creeping in) shows up here and is
/// reviewed on purpose.
const HELP: &str = "usage: dnsreconcile [-h] --records RECORDS --token-file TOKEN_FILE [--yes]

Reconcile the Cloudflare DNS records of one zone with a declared set.

records.json declares the zone, the tunnel target (<id>.cfargotunnel.com), the tunnel targets
another workspace owns (foreign), the hostnames that take a proxied CNAME to the tunnel (cnames)
and the unproxied A records (a, a map of hostname to address):

  {\"zone\": \"example.org\", \"tunnel\": \"<id>.cfargotunnel.com\", \"foreign\": [],
   \"cnames\": [\"app.example.org\"], \"a\": {\"mgmt.example.org\": \"192.0.2.23\"}}

UPSERT ONLY, never a delete. A record whose content is a foreign tunnel is left alone; more
than one existing record of the type is an ambiguity and is refused for that name. Without
--yes it only reports what it would create or change (the dry run). Exit 1 when any name
failed. The token is read from a file and never printed.

options:
  -h, --help            show this help message and exit
  --records RECORDS     the records file (JSON)
  --token-file TOKEN_FILE
                        a file holding the API token
  --yes                 really write (default: the dry run)
";

#[test]
fn help_exits_zero_with_the_neutral_text() {
    // The program's name in the usage line is its file name.
    let o = run(&["--help"], None);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(text(&o.stdout), HELP);
    assert!(o.stderr.is_empty());
}

#[test]
fn missing_arguments_are_a_usage_error() {
    let o = run(&[], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    let err = text(&o.stderr);
    assert!(err.starts_with("usage: "), "{err}");
    assert!(err.contains("error: the following arguments are required: --records, --token-file"));
}

#[test]
fn an_unknown_argument_is_a_usage_error() {
    let o = run(&["--records", "r", "--token-file", "t", "--bogus"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).contains("error: unrecognized arguments: --bogus"));
}

#[test]
fn a_missing_records_file_stops_with_the_file_error() {
    // A missing file inside a fresh temp dir this test creates: ENOENT
    // everywhere. (An absolute path outside it, e.g. under /, is EACCES in
    // a sandbox that denies access to the root directory.)
    let missing = scratch("missingrecords")
        .join("records.json")
        .to_string_lossy()
        .into_owned();
    let o = run(&["--records", &missing, "--token-file", "t"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert_eq!(
        text(&o.stderr).trim_end(),
        format!("FileNotFoundError: [Errno 2] No such file or directory: '{missing}'")
    );
}

#[test]
fn a_malformed_records_file_stops_with_the_json_error() {
    let (r, t) = files("badjson", "this is not json", "tok\n");
    let o = run(&["--records", &r, "--token-file", &t], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stderr).trim_end(),
        "Expecting value: line 1 column 1 (char 0)"
    );
}

#[test]
fn an_empty_token_is_refused_before_any_call() {
    let (r, t) = files("emptytoken", &records_json().to_string(), " \n");
    let o = run(&["--records", &r, "--token-file", &t], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert_eq!(text(&o.stderr).trim_end(), "empty API token");
}

#[test]
fn a_dry_run_reports_and_warns_about_the_api_base() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let (r, t) = files("dry", &records_json().to_string(), "tok\n");
    let o = run(&["--records", &r, "--token-file", &t], Some(&base));
    assert_eq!(o.status.code(), Some(0));
    let out = text(&o.stdout);
    assert_eq!(out.lines().count(), 5, "{out}");
    assert!(out.ends_with(
        "cloudflare-dns-reconcile: 4 name(s), 4 change(s) (dry run, nothing written), rc=0\n"
    ));
    // The base override sends the token anywhere, so a run says so, on
    // stderr only (stdout is the report).
    let err = text(&o.stderr);
    assert!(
        err.contains("DNSRECONCILE_API_BASE is set") && err.contains(&base),
        "{err}"
    );
    assert!(!out.contains("DNSRECONCILE_API_BASE"));
    assert!(fake.lock().unwrap().log.iter().all(|r| r.method == "GET"));
}

#[test]
fn yes_writes_and_the_token_is_never_printed() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let (r, t) = files("yes", &records_json().to_string(), "sekret-token-value\n");
    let o = run(&["--records", &r, "--token-file", &t, "--yes"], Some(&base));
    assert_eq!(o.status.code(), Some(0));
    let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
    assert!(!all.contains("sekret-token-value"), "{all}");
    assert_eq!(fake.lock().unwrap().snapshot().len(), 4);
}

#[test]
fn a_missing_zone_is_the_scope_message_on_stderr() {
    let fake = Arc::new(Mutex::new(Fake::new()));
    let base = serve(Arc::clone(&fake));
    let mut rec = records_json();
    rec["zone"] = serde_json::json!("absent.example.org");
    let (r, t) = files("nozone", &rec.to_string(), "tok\n");
    let o = run(&["--records", &r, "--token-file", &t], Some(&base));
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert!(text(&o.stderr).contains("zone lookup failed (token scope?)"));
}

#[test]
fn a_malformed_api_reply_stops_the_run_after_the_lines_printed() {
    let fake = Arc::new(Mutex::new({
        let mut f = Fake::new();
        seed_equal(&mut f);
        f.fail = Some(Fail::Malformed("docs.example.org".to_string()));
        f
    }));
    let base = serve(Arc::clone(&fake));
    let (r, t) = files("badreply", &records_json().to_string(), "tok\n");
    let o = run(&["--records", &r, "--token-file", &t, "--yes"], Some(&base));
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(text(&o.stdout), "[app.example.org] ok\n");
    assert_eq!(
        text(&o.stderr).lines().last().unwrap_or_default(),
        "Expecting value: line 1 column 1 (char 0)"
    );
}
