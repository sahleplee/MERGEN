# Feroxbuster adapter and captured evidence

The adapter targets Feroxbuster 2.13.1 and Bubblewrap 0.13.1. The installed Kali
packages measured in this development environment are `2.13.1-0kali3` and
`0.13.1-1`. Their binary hashes are recorded in the compatibility manifest.
Full pilot qualification remains separate from these WSL development tests.

## Pinned source contract

Feroxbuster tag `v2.13.1` resolves to commit
`aa8e1335801e91d98ce0d4fd148c2159a667a83b`.

- [Configuration](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/config/container.rs)
  reads global, XDG, executable-side and current-directory config files, in
  that order. Later config and CLI settings overwrite earlier settings.
- [Response serialization](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/response.rs)
  emits `type: response` JSON objects. Real `--silent --json` stdout has blank
  lines between newline-terminated objects; the parser permits those lines.
- [Heuristics](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/heuristics.rs)
  and [scanner setup](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/scanner/ferox_scanner.rs)
  send connectivity and directory-listing checks before the word requester.
- [Word requester](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/scanner/requester.rs)
  rate-limits word requests with a one-second refill and a half-capacity initial
  bucket. The startup checks are outside that limiter.
- [Request helper](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/utils.rs)
  sends those startup requests directly; `--dont-scan` is checked in the word
  request path, so it does not disable the startup checks.
- [HTTP client](https://github.com/epi052/feroxbuster/blob/aa8e1335801e91d98ce0d4fd148c2159a667a83b/src/client.rs)
  disables following redirects by default.

## Execution and scope

`prepare` takes an already approved URL, its fixed IPv4 address and a private,
scope-filtered wordlist snapshot. The caller must filter entries through the
shared scope checks before calling it. It must not pass the mutable original
user file. Preparation reads at most 1 MiB, copies bytes into a private temporary
directory, computes their SHA-256 and bind-mounts the copy read-only.

The Bubblewrap view exposes the executable alone under `/app`, shared runtime
libraries, the system CA bundle/directory, minimal `/dev` and `/proc`, and task-specific
hosts/NSS/resolver files. No host root, HOME, current directory or host `/etc`
tree is bound. All four Ferox config lookup locations are therefore absent.
HOME, XDG and cwd are freshly created. The inner environment is cleared,
including proxy, custom certificate, header and token settings. CA inputs match
native curl's explicit bundle and CA directory: `/etc/ssl/certs` is mounted
read-only along with `/usr/share/ca-certificates` and, when present,
`/usr/local/share/ca-certificates`. These narrow source directories keep the
hashed certificate symlinks readable; no general `/usr/share` tree is exposed.
`SSL_CERT_FILE` and `SSL_CERT_DIR` are fixed to the system bundle/directory,
overriding hostile inherited SSL settings. Custom root/client certs cannot
arrive through hidden config. Hostname URLs retain Host and TLS SNI and
resolve through the task's hosts file, with `hosts: files` and no DNS fallback.
The network namespace is shared: this is config/resolution control, **not a
kernel network egress boundary**.

The generated Ferox command uses one URL, GET, one thread, one scan, the
approved local wordlist, no recursion, no link extraction, no wildcard filtering,
no state files and JSON-only output. `--scan-dir-listings` keeps the approved
word scan running even when the page looks like a directory index; recursion
and link extraction remain disabled. Redirects, replay/proxy, dynamic word,
extension and backup collection remain disabled by clean defaults. The caller
enforces the shared origin deadline and cancellation with the existing runner.
The same prepared wrapper with `--version` is a real namespace/mount/executable
smoke check; failure must prevent the discovery command from running.

The parser separately recognizes response, configuration, statistics and log
records. Only strict GET responses with a canonical URL in the caller's exact
approved URL set can produce observations. Unknown or malformed records,
foreign origins, unapproved URLs, non-GET methods, invalid headers and conflicting
duplicates fail atomically. Redirect destinations are retained as strings and
are never followed by the adapter. Body truncation is retained explicitly.
Normal exit 0 and complete stdout/stderr capture are prerequisites. Production
uses `parse_completed`, not the lower-level response-only `parse_jsonl` helper.
The command additionally writes its supported JSON output to `/dev/stderr`:
that stream contains effective configuration, duplicate response records and
the final statistics object (which is not newline-terminated). Completion
requires exactly one approved configuration and final statistics, one scan,
all approved snapshot words plus the normal base request and two startup
requests (the caller supplies the approved word count), zero transport/format/
certificate errors, and matching response counts/content in both streams.
It also checks the configured rate and TLS exception against the caller's
settings. No record may follow the final statistics. This distinguishes a
complete empty result from a scan that never connected.

The user explicitly permits the same-origin slashless `/app` startup check for
an `/app/` target. This does not authorize sibling paths or other origins.

## Measured rate semantics

`rate-kali-2.13.1/provenance.json` records two real loopback runs with ten
deterministic wordlist entries, a 35 ms handler delay, exact argv, per-request
arrival times, independent concurrency counts and stream hashes. Both runs
produced thirteen GETs: two startup checks, the empty/base word request and ten
wordlist entries.

| Flag | Maximum requests in a half-open sliding 1-second window | Peak concurrency |
|---:|---:|---:|
| `--rate-limit 1` | 3 | 1 |
| `--rate-limit 5` | 5 | 1 |

At rate 1, the first three requests arrived about 74 ms apart in total; the ten
wordlist entries then arrived approximately one second apart. No supported CLI
flag disables the two startup checks. `--dont-filter` removes additional
wildcard probing and `--dont-extract-links` removes robots/link extraction.

The user explicitly accepted the two startup GETs per task in addition to the
selected word-discovery rate. Preview and report must state that definition;
`--http-rate 1` must not be described as an unconditional cap of one request in
every second. All startup checks remain subject to scope, TLS and the total
origin deadline. The caller serializes work and places a full one-second quiet
barrier between native HTTP and Ferox phases and between Ferox tasks to avoid
combining separate phase/task bursts.

## Capture provenance and limits

`captured-kali-2.13.1` is an earlier real loopback run with a private wordlist
(`known`, `dir/`, `redirect`, `missing`). Its observer saw no redirect or link
follow-up requests and no Authorization/Cookie headers despite a hostile outer
HOME/cwd config and proxy environment. Host remained `lab.mergen.invalid:19081`.
The former test treated slashless `/app` as disallowed and its final assertion
failed; the later user decision explicitly permits that same-origin spelling.
The original capture bytes and exit records were preserved unchanged.

`isolation-kali-2.13.1` uses the actual Rust `prepare` command, with hostile
private XDG, executable-side and cwd configs plus proxy/custom-CA environment
variables. The approved source wordlist was changed after preparation to include
traversal and an observer URL; all three runs retained the original snapshot.
Plain HTTP and explicit insecure TLS each made seven approved GETs, with zero
redirect/link/proxy observer requests and no leaked Authorization/Cookie/custom
headers. A directory-index title did not prevent word scanning. HTTPS retained
Host and the `lab.mergen.invalid` TLS SNI name. Default verification rejected
the self-signed server before sending an HTTP request, even though Ferox exited
0. Its raw completion statistics show one certificate error and zero scans;
the completion parser rejects this result. Regression tests also reject its
statistics after removing the trailing human-readable error, so rejection does
not rely only on malformed JSON.

No actual OS `/etc` config was modified. The global location is verified by the
final mount-view test (all four config paths absent), not by replacing the real
global file with hostile content. A separate real mount test deliberately makes
the host snapshot writable, then proves the inner bind still rejects writes.
The initial nested-lab attempt hit an execution permission error and was
abandoned; it is not an additional product precondition. The final successful
measurements use one namespace layer. These are direct adapter tests, not the
integrated P3 acceptance matrix. Source-derived negative parser tests
are synthetic test inputs, not captured scans. Tests exercise malformed data,
scope rejection, snapshot mutation, version gates and exact bundled wordlist
identity without running network scans. An explicitly ignored test runs the real
namespace/executable and mount checks when requested in the Kali lab.

The final CA-directory parity change is covered by the existing real mount-view
test: a system hashed symlink resolves to a readable PEM certificate, all CA
mounts show `ro` in the namespace's mount table, inherited SSL overrides are
replaced, and all four config locations remain absent. It never attempts to
write an actual system CA directory. Earlier HTTP/TLS captures predate this
directory-mount change and retain their original recorded argv; they were not
rewritten or relabeled as a new full TLS matrix.
