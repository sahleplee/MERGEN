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
libraries, the system CA bundle, minimal `/dev` and `/proc`, and task-specific
hosts/NSS/resolver files. No host root, HOME, current directory or host `/etc`
tree is bound. All four Ferox config lookup locations are therefore absent.
HOME, XDG and cwd are freshly created. The inner environment is cleared,
including proxy, custom certificate, header and token settings. The only CA
input exposed is `/etc/ssl/certs/ca-certificates.crt`; custom root/client certs
cannot arrive through hidden config. Hostname URLs retain Host and TLS SNI and
resolve through the task's hosts file, with `hosts: files` and no DNS fallback.
The network namespace is shared: this is config/resolution control, **not a
kernel network egress boundary**.

The generated Ferox command uses one URL, GET, one thread, one scan, the
approved local wordlist, no recursion, no link extraction, no wildcard filtering,
no state files and JSON-only output. Redirects, replay/proxy, dynamic word,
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
Normal exit 0 and complete stdout/stderr capture are prerequisites to successful
parsing; the parser cannot prove process completion from JSONL alone.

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

Neither capture is a complete four-config-location, TLS, mutated-wordlist or
integrated P3 acceptance matrix. Those checks are performed separately before
claiming full P3 development acceptance. Source-derived negative parser tests
are synthetic test inputs, not captured scans. Tests exercise malformed data,
scope rejection, snapshot mutation, version gates and exact bundled wordlist
identity without running network scans. An explicitly ignored test runs the real
namespace/executable version smoke check when requested in the Kali lab.
