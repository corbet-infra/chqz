//! `dnsreconcile`: reconcile the Cloudflare DNS records of one zone with a
//! declared set. See the crate documentation in `lib.rs`.
//!
//! ```text
//! dnsreconcile --records records.json --token-file FILE [--yes]
//! ```
//!
//! The flags, the output text and the exit codes match the former Python
//! program (including how its argument parser took abbreviations, `=` forms
//! and `--`); the help text is new and neutral. See `parse_args` below.

use dnsreconcile::{fatal_text, parse_records, read_text, reconcile, Cf, Fatal, CF, PROG};
use std::process::ExitCode;

const DESCRIPTION: &str = "Reconcile the Cloudflare DNS records of one zone with a declared set.

records.json declares the zone, the tunnel target (<id>.cfargotunnel.com), the tunnel targets
another workspace owns (foreign), the hostnames that take a proxied CNAME to the tunnel (cnames)
and the unproxied A records (a, a map of hostname to address):

  {\"zone\": \"example.org\", \"tunnel\": \"<id>.cfargotunnel.com\", \"foreign\": [],
   \"cnames\": [\"app.example.org\"], \"a\": {\"mgmt.example.org\": \"192.0.2.23\"}}

UPSERT ONLY, never a delete. A record whose content is a foreign tunnel is left alone; more
than one existing record of the type is an ambiguity and is refused for that name. Without
--yes it only reports what it would create or change (the dry run). Exit 1 when any name
failed. The token is read from a file and never printed.";

/// The usage line.
fn usage(prog: &str) -> String {
    format!("usage: {prog} [-h] --records RECORDS --token-file TOKEN_FILE [--yes]")
}

fn help_text(prog: &str) -> String {
    format!(
        "{}\n\n{DESCRIPTION}\n\noptions:\n  -h, --help            show this help message and exit\n  --records RECORDS     the records file (JSON)\n  --token-file TOKEN_FILE\n                        a file holding the API token\n  --yes                 really write (default: the dry run)\n",
        usage(prog)
    )
}

/// The value the Python program would take for an argument, after the
/// abbreviation and dash rules of its parser (allow_abbrev on, no option-like
/// values). `--records=` with an empty value counts as present.
enum ArgError {
    /// Print the help on stdout and exit 0.
    Help,
    /// `argument --records: expected one argument`
    ExpectedOne(&'static str),
    /// `argument --yes: ignored explicit argument 'x'`
    IgnoredExplicit(&'static str, String),
    /// `argument -h/--help: ignored explicit argument 'x'`
    HelpIgnored(String),
}

struct Args {
    records: Option<String>,
    token_file: Option<String>,
    yes: bool,
    extras: Vec<String>,
    /// The first immediate parse error, in argument order.
    error: Option<ArgError>,
}

/// Does this token look like an option (so it cannot be an option's value)?
/// Mirrors argparse: a token starting with `-` that is not a negative number
/// (this program has no numeric options, so `-5`/`-.5`/`-5x` qualify as
/// values, `-x` and `--bogus` do not) and is not exactly `-`.
fn looks_like_option(tok: &str) -> bool {
    if tok == "-" {
        return false;
    }
    if !tok.starts_with('-') {
        return false;
    }
    let rest = &tok[1..];
    // Negative number: -5, -.5, -5x (argparse's _negative_number_matcher,
    // with no option strings that look like numbers).
    let mut chars = rest.chars();
    let negative_number = match chars.next() {
        Some(c) if c.is_ascii_digit() => true,
        Some('.') => matches!(chars.next(), Some(c) if c.is_ascii_digit()),
        _ => false,
    };
    !negative_number
}

fn parse_args(argv: &[String]) -> Args {
    let mut a = Args {
        records: None,
        token_file: None,
        yes: false,
        extras: Vec::new(),
        error: None,
    };
    let mut i = 0usize;
    let mut only_positional = false;
    while i < argv.len() {
        let tok = &argv[i];
        if only_positional {
            a.extras.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            // argparse: `--` is consumed as the separator only when what
            // follows is parsed as positionals; with nothing left (or with
            // extras already) it is itself reported as unrecognized. The
            // observed behaviour: a trailing `--` is `unrecognized
            // arguments: --`; `-- extra` is `-- extra`.
            a.extras.push("--".to_string());
            i += 1;
            only_positional = true;
            continue;
        }
        // Long options, with allow_abbrev (a unique prefix matches; an
        // ambiguous prefix matches nothing and the token is a positional --
        // here every prefix of the three names is unambiguous).
        if let Some(long) = tok.strip_prefix("--") {
            let (name, inline_val): (&str, Option<String>) = match long.find('=') {
                Some(eq) => (&long[..eq], Some(long[eq + 1..].to_string())),
                None => (long, None),
            };
            let matched: Option<&'static str> =
                if "--records".starts_with(&format!("--{name}")) && !name.is_empty() {
                    Some("records")
                } else if "--token-file".starts_with(&format!("--{name}")) && !name.is_empty() {
                    Some("token-file")
                } else if "--yes".starts_with(&format!("--{name}")) && !name.is_empty() {
                    Some("yes")
                } else if "--help".starts_with(&format!("--{name}")) && !name.is_empty() {
                    Some("help")
                } else if name.is_empty() {
                    Some("")
                } else {
                    None
                };
            match matched {
                Some("help") => {
                    if a.error.is_none() {
                        if let Some(v) = inline_val {
                            a.error = Some(ArgError::HelpIgnored(v));
                        } else {
                            a.error = Some(ArgError::Help);
                        }
                    }
                    i += 1;
                    continue;
                }
                Some("yes") => {
                    if a.error.is_none() {
                        if let Some(v) = inline_val {
                            a.error = Some(ArgError::IgnoredExplicit("--yes", v));
                        } else {
                            a.yes = true;
                        }
                    }
                    i += 1;
                    continue;
                }
                Some("records") | Some("token-file") => {
                    let canon: &'static str = if matched == Some("records") {
                        "--records"
                    } else {
                        "--token-file"
                    };
                    let value = if let Some(v) = inline_val {
                        Some(v)
                    } else if i + 1 < argv.len() && !looks_like_option(&argv[i + 1]) {
                        i += 1;
                        Some(argv[i].clone())
                    } else {
                        None
                    };
                    match value {
                        Some(v) => {
                            if canon == "--records" {
                                a.records = Some(v);
                            } else {
                                a.token_file = Some(v);
                            }
                        }
                        None => {
                            if a.error.is_none() {
                                a.error = Some(ArgError::ExpectedOne(canon));
                            }
                        }
                    }
                    i += 1;
                    continue;
                }
                _ => {
                    a.extras.push(tok.clone());
                    i += 1;
                    continue;
                }
            }
        }
        // Short options: only -h exists. A token like `-hx` prints the help;
        // `-h=x` is an error; anything else starting with `-` (and longer
        // than `-`) is an unrecognized positional, deferred like long ones.
        if tok.starts_with('-') && tok.len() > 1 {
            if tok == "-h" || tok.starts_with("-h") && !tok.starts_with("-h=") {
                if a.error.is_none() {
                    a.error = Some(ArgError::Help);
                }
            } else if let Some(v) = tok.strip_prefix("-h=") {
                if a.error.is_none() {
                    a.error = Some(ArgError::HelpIgnored(v.to_string()));
                }
            } else {
                a.extras.push(tok.clone());
            }
            i += 1;
            continue;
        }
        a.extras.push(tok.clone());
        i += 1;
    }
    a
}

fn arg_error(prog: &str, msg: &str) -> ! {
    eprintln!("{}", usage(prog));
    eprintln!("{prog}: error: {msg}");
    std::process::exit(2);
}

fn run() -> Result<i32, Fatal> {
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let prog = std::env::args_os()
        .next()
        .map(|a| {
            let s = a.to_string_lossy().into_owned();
            // argparse uses the basename of argv[0].
            match s.rsplit('/').next() {
                Some(b) if !b.is_empty() => b.to_string(),
                _ => s,
            }
        })
        .unwrap_or_else(|| PROG.to_string());
    let a = parse_args(&argv);
    match &a.error {
        Some(ArgError::Help) => {
            print!("{}", help_text(&prog));
            return Ok(0);
        }
        Some(ArgError::ExpectedOne(opt)) => {
            arg_error(&prog, &format!("argument {opt}: expected one argument"))
        }
        Some(ArgError::IgnoredExplicit(opt, v)) => arg_error(
            &prog,
            &format!("argument {opt}: ignored explicit argument '{v}'"),
        ),
        Some(ArgError::HelpIgnored(v)) => arg_error(
            &prog,
            &format!("argument -h/--help: ignored explicit argument '{v}'"),
        ),
        None => {}
    }
    let mut missing: Vec<&str> = Vec::new();
    if a.records.is_none() {
        missing.push("--records");
    }
    if a.token_file.is_none() {
        missing.push("--token-file");
    }
    if !missing.is_empty() {
        arg_error(
            &prog,
            &format!(
                "the following arguments are required: {}",
                missing.join(", ")
            ),
        );
    }
    if !a.extras.is_empty() {
        arg_error(
            &prog,
            &format!("unrecognized arguments: {}", a.extras.join(" ")),
        );
    }
    let records_path = a.records.expect("checked above");
    let token_path = a.token_file.expect("checked above");
    // Python order: records first, then the token file.
    let rec_text = read_text(&records_path)?;
    let rec = parse_records(&rec_text)?;
    let token_raw = read_text(&token_path)?;
    let token = token_raw.trim().to_string();
    if token.is_empty() {
        // `sys.exit("empty API token")`: printed on stderr, exit 1.
        eprintln!("empty API token");
        return Ok(1);
    }
    let base = match std::env::var("DNSRECONCILE_API_BASE") {
        Ok(b) => {
            // A hook for a fake API in tests. It sends the token wherever it
            // points, so a run that sets it says so (stderr only: stdout is
            // the program's report).
            eprintln!("warning: DNSRECONCILE_API_BASE is set; the API token goes to {b}");
            b
        }
        Err(_) => CF.to_string(),
    };
    let cf = Cf::new(token.clone(), base);
    let out = reconcile(&rec, &token, a.yes, &cf);
    for line in &out.lines {
        println!("{line}");
    }
    match &out.fatal {
        None => Ok(out.rc),
        Some(f) => {
            let msg = fatal_text(f);
            if msg == "zone lookup failed (token scope?)" {
                // `sys.exit(...)` again: stderr, exit 1.
                eprintln!("{msg}");
                Ok(1)
            } else {
                Err(Fatal(msg))
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(f) => {
            eprintln!("{}", fatal_text(&f));
            ExitCode::from(1)
        }
    }
}
