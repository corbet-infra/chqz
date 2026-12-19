# chqz

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

Zones: sites, address bands, DNS zones. This repository is the letter `z` of the `chq`
family (the machines and what runs them), a sub-library of `chqn` (the network as a
whole). It holds the packages of that letter; each keeps its own directory, its own
manifest root and its own `Cargo.lock`. Today it holds one package.

| Package | Kind | What | Where | Consumer |
|---|---|---|---|---|
| `dnsreconcile` | Rust crate (the command `dnsreconcile`) | Reconciles the Cloudflare DNS records of one zone with a declared set: proxied `CNAME`s to a tunnel for every hostname in `cnames`, unproxied `A` records for `a` (`{host: ip}`). UPSERT ONLY, never a delete; a record whose content is a foreign tunnel is left alone; a name with more than one existing record is refused. Without `--yes` it only reports (the dry run). | [`dnsreconcile/`](dnsreconcile/) (`src/`, `tests/`) | a deployment takes the released binary (version and checksum) and a `records.json` rendered from its own configuration, and runs it with its token file |

The packages are independent: there is no root workspace. Build and test one with
`cargo test --manifest-path dnsreconcile/Cargo.toml`, or from inside its directory.

## Usage

```text
dnsreconcile --records records.json --token-file FILE [--yes]
```

`records.json` declares the zone, the tunnel target (`<id>.cfargotunnel.com`), the
tunnel targets another workspace owns (`foreign`), the hostnames that take a proxied
`CNAME` to the tunnel (`cnames`) and the unproxied `A` records (`a`, a map of
hostname to address):

```json
{
  "zone": "example.org",
  "tunnel": "01234567-89ab-cdef-0123-456789abcdef.cfargotunnel.com",
  "foreign": ["fedcba98-7654-3210-fedc-ba9876543210.cfargotunnel.com"],
  "cnames": ["app.example.org"],
  "a": {"mgmt.example.org": "192.0.2.23"}
}
```

The token is read from the token file and never printed. Network: the Cloudflare API
(`https://api.cloudflare.com/client/v4`) over TLS, with the Mozilla root certificates
built into the binary (no CA bundle is read from the system, so a bare container
works) — GET zones by name, GET/POST/PUT dns_records, 30 s timeout, bearer token, JSON
bodies `{"type", "name", "content", "proxied", "ttl": 1}`.

`DNSRECONCILE_API_BASE` replaces the API base. It is a hook for tests, for a fake API on
a local address, and **a deployment must never set it**: the bearer token goes wherever
it points, over plain `http://` too. A run that sets it prints a warning on stderr.

The last line reports the counts: `cloudflare-dns-reconcile: N name(s), M change(s),
rc=R` (plus ` (dry run, nothing written)` without `--yes`). Exit 1 when any name
failed (HTTP error, `success != true`, ambiguity, zone lookup, empty token).

## History

`dnsreconcile` is a Rust rewrite of the former Python program
`cloudflare-dns-reconcile.py` (with its decision test
`cloudflare-dns-reconcile-test.py`). The two copies of that program — in the
infrastructure repository and in the workloads that ran it — end with this one
source. The port keeps the program's flags, output text and exit codes byte for
byte, including where it stopped: a malformed JSON body or a dropped connection
stopped the old program with an uncaught exception, and stops this one the same
way (the one-line fatal message names the Python exception; it carries no
traceback). The wording and position of a JSON error follow the old decoder for the
common shapes (a bare word, a missing value, a missing delimiter, extra data); the rarer
shapes are best effort, and Python's own wording changed between its versions. The
decision function `decide` is ported as a pure function (`dnsreconcile::decide`), with
the old test's assertions in `tests/decide.rs`.

What differs from the old program, on purpose:

- `--help` is a new, short text (the old one named the deployment it served). The
  argument rules are the old ones (abbreviations, `--opt=value`, `--`, exit 2 with the
  parser's message), but the usage line is not wrapped to the terminal width.
- The 30 s timeout bounds a whole call; the old program's `timeout=30` applied to each
  socket operation.
- Redirects are not followed; the old program followed them. The Cloudflare API does not
  redirect.

## Checks and releases

`.ci/ccid.toml` declares every check of every package (rendered with `ccid render`;
the generated files are never edited by hand):

| Package | Checks |
|---|---|
| `dnsreconcile` | `cargo fmt`, `cargo clippy` with warnings denied and `cargo test` of the crate. The tests run against a fake Cloudflare API on `127.0.0.1` (state model, request log, failure injection: HTTP 500, `success: false`, malformed JSON, connection reset, missing zone, empty token); the HTTPS path is tested against a fake with a self-signed certificate (`tests/tls.rs`: the built-in roots refuse it without panicking, a trusted root lets a whole run through); the binary is run for its arguments, files, exit codes and stderr text (`tests/cli.rs`); no real API is contacted |

`dnsreconcile` has a release. It is built when it is dispatched, never on a commit:
one static x86_64 Linux binary (`dnsreconcile-v<version>-x86_64-unknown-linux-musl`)
plus `SHA256SUMS`. A release is tagged `dnsreconcile-v<version>`, the version being
the one in `dnsreconcile/Cargo.toml`. A deployment pins the version and the checksum
of that file; it fetches the binary and never compiles it. The build script is
`.ci/dnsreconcile-release-build.sh`.

## Licences

The packages need not share one licence, so there is no licence file at the root.
Each package states its terms in its own directory. The licence set of this letter
is the owner's to add.
