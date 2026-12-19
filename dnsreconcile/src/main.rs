//! `dnsreconcile`: reconcile the Cloudflare DNS records of one zone with a
//! declared set. See the crate documentation in `lib.rs`.
//!
//! ```text
//! dnsreconcile --records records.json --token-file FILE [--yes]
//! ```
//!
//! The flags, the output text and the exit codes match the former Python
//! program `cloudflare-dns-reconcile.py` (including its argparse behaviour);
//! see `parse_args` below.

use dnsreconcile::{fatal_text, parse_records, read_text, reconcile, Cf, Fatal, CF, PROG};
use std::process::ExitCode;

const DESCRIPTION: &str = "Reconcile the Cloudflare DNS records that srv's tunnel and srv's unproxied names need (O89 / \"what stays on srv\": moved to Frankfurt; workloads brh-fra-k8s/edge/dns).\n\n  cloudflare-dns-reconcile.py --records records.json --token-file FILE [--yes]\n\nrecords.json (rendered by tools/cloudflare-dns-render.sh from the nixnas configuration, nixnet.ingress):\n  zone, tunnel (<id>.cfargotunnel.com), foreign [tunnel targets another workspace owns], cnames [host...] (proxied CNAME to the tunnel),\n  a {host: ip} (unproxied A records).\n\nThe semantics are those of the srv unit it replaces (nixnet-ingress-dns-reconcile): UPSERT ONLY, never a delete; a record whose content is a\nforeign tunnel is left alone; more than one existing record of the type is an ambiguity and is refused for that name. Without --yes it only\nreports what it would create or change (the dry run). Exit 1 when any name failed. Standard library only; the token is never printed.";

/// The usage line(s), wrapped the way argparse wraps them
/// (`HelpFormatter._format_usage`): if `usage: <prog>` is at most 3/4 of the
/// text width, the parts `[-h]`, `--records RECORDS`, `--token-file
/// TOKEN_FILE`, `[--yes]` follow it on the first line, packed greedily, with
/// continuations indented by its length; otherwise the prog stands alone on
/// its line and the parts are indented by seven spaces (`usage: `). The text
/// width is `COLUMNS` minus two (else 80 minus two) — the same fallback
/// `shutil.get_terminal_size` uses when the output is not a terminal.
fn usage(prog: &str) -> String {
    let width = term_width();
    let parts = [
        "[-h]",
        "--records RECORDS",
        "--token-file TOKEN_FILE",
        "[--yes]",
    ];
    let prefix = "usage: ";
    if prefix.len() + prog.len() <= (3 * width) / 4 {
        let indent = format!("{prefix}{prog} ");
        let mut lines: Vec<String> = Vec::new();
        let mut cur = indent.clone();
        for (i, part) in parts.iter().enumerate() {
            if i == 0 {
                cur.push_str(part);
            } else if cur.len() + 1 + part.len() <= width {
                cur.push(' ');
                cur.push_str(part);
            } else {
                lines.push(cur);
                cur = format!("{}{}", " ".repeat(indent.len()), part);
            }
        }
        lines.push(cur);
        lines.join("\n")
    } else {
        let cont = " ".repeat(prefix.len());
        let mut lines: Vec<String> = vec![format!("{prefix}{prog}")];
        let mut cur = String::new();
        for part in parts {
            if cur.is_empty() {
                cur = format!("{cont}{part}");
            } else if cur.len() + 1 + part.len() <= width {
                cur.push(' ');
                cur.push_str(part);
            } else {
                lines.push(cur);
                cur = format!("{cont}{part}");
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
        lines.join("\n")
    }
}

/// The terminal width argparse wraps at (see [`usage`]).
fn term_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(80)
        .saturating_sub(2)
}

fn help_text(prog: &str) -> String {
    // argparse's HelpFormatter._format_action, for this program's four
    // actions (invocations `-h, --help`, `--records RECORDS`,
    // `--token-file TOKEN_FILE`, `--yes`; the longest is 23, so
    // `_action_max_length + 2` is 25 and never binds):
    //   help_position = min(25, min(24, max(width - 20, 4))), indent 2
    //   action_width  = help_position - 2 - 2
    // An invocation at most action_width long carries its help on the same
    // line, padded to help_position with two spaces after the field; a
    // longer one puts the help on the next line at help_position. The help
    // text wraps at max(width - help_position, 11). The two actions without
    // help are printed bare. (Verified against the old program across
    // COLUMNS 26..71 and the defaults.)
    let width = term_width();
    let u = usage(prog);
    let help_position = 24usize.min(width.saturating_sub(20).max(4));
    let action_width = help_position.saturating_sub(4);
    let help_width = width.saturating_sub(help_position).max(11);
    let entry = |inv: &str, help: &str| -> String {
        let mut out = String::new();
        let first_line_words: Vec<&str> = help.split(' ').collect();
        let wrapped = wrap_words(&first_line_words, help_width);
        if inv.len() <= action_width {
            let mut line = format!("  {inv:<action_width$}  ");
            line.push_str(&wrapped[0]);
            out.push_str(&line);
            out.push('\n');
        } else {
            out.push_str(&format!("  {inv}\n"));
            out.push_str(&" ".repeat(help_position));
            out.push_str(&wrapped[0]);
            out.push('\n');
        }
        for extra in &wrapped[1..] {
            out.push_str(&" ".repeat(help_position));
            out.push_str(extra);
            out.push('\n');
        }
        out
    };
    format!(
        "{u}\n\n{DESCRIPTION}\n\noptions:\n{}  --records RECORDS\n  --token-file TOKEN_FILE\n{}",
        entry("-h, --help", "show this help message and exit"),
        entry("--yes", "really write (default: the dry run)"),
    )
}

/// Greedy word wrap at `width` columns (textwrap's behaviour for these
/// texts: words are never split — the longest word, `(default:`, is 9
/// columns and the wrap width is at least 11).
fn wrap_words(words: &[&str], width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in words {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.len() + 1 + word.len() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(cur);
            cur = word.to_string();
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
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
    let base = std::env::var("DNSRECONCILE_API_BASE").unwrap_or_else(|_| CF.to_string());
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
