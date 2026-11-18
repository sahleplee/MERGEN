# RustScan 2.4.1 adapter evidence

The supported upstream version is exactly `2.4.1`. Kali package version
`2.4.1-0kali1` is the APT package revision, not the expected `--version` banner.
The CLI banner is source-derived (`rustscan 2.4.1`); a real binary has not yet
been executed in this environment. Qualification remains **pending**.

## Pinned primary sources

Tag `2.4.1` resolves to commit `b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803`
in the upstream repository (which redirects from RustScan/RustScan to
bee-san/RustScan).

- [main.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/main.rs):
  configuration is read before `--no-config` controls merging; greppable output
  emits one `IPv4 -> [port,port]` line for each host with open ports. Hosts with
  no open ports produce no result line.
- [input.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/input.rs):
  supported switches, config merge behavior and clap-derived version banner.
  `--range` accepts one inclusive range; `--ports` is a comma-delimited
  `Vec<u16>`. Repeated `--ports` uses clap's append behavior for vector fields;
  this needs real-binary acceptance when the package becomes available.
- [tui.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/tui.rs):
  `warning!`, `detail!` and `output!` macros suppress stdout in greppable mode.
- [scripts/mod.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/scripts/mod.rs):
  `ScriptsRequired::None` does not read script files or initialize scripts.
- [config.toml](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/config.toml):
  upstream's 1,000-port list. Source SHA-256:
  `738117f2a04025c77241d2cd1ae61225aafb37629adccc802ab062c0f46f2916`.
  `config/rustscan-2.4.1-top1000.txt` contains its `[ports]` keys, in source
  order, one decimal port per LF-terminated line. SHA-256:
  `9b90258e931a697e2a5f7d037e22a9c701e601be68fab4c4b3d944e6441409f2`.
  Tests enforce the digest and 1,000 unique nonzero entries. These port numbers
  are factual data extracted from upstream's GPL-3.0 repository.

## Execution and parsing contract

The command uses `--greppable --scripts none --no-config --config-path /dev/null`
and `--batch-size 64`. The config path prevents the unconditional config read
from parsing user settings even before merging is disabled. This is the Linux
adapter; `/dev/null` is a platform path. The batch size is connection
concurrency, not a requests-per-second rate.

Only typed IPv4 targets and prevalidated nonzero TCP port sets reach argument
construction. Contiguous sets use `--range first-last`; fragmented sets use
repeated `--ports` arguments of at most 1,000 ports each, avoiding Linux's
per-argument length limit without adding a port outside the authorized set.

The parser accepts one newline-terminated record for exactly the expected IPv4
and a subset of the requested TCP ports. It emits only open-port observations
with the supplied evidence ID. Unknown output, other addresses/ports, duplicate
records, malformed data, incomplete lines and invalid UTF-8 are errors;
repeated authorized ports in one record normalize to one observation.
No partial observations escape a parse failure. Empty stdout means no open-port
observations only after the caller proves normal exit 0, complete output capture and
empty stderr.

RustScan's format has no completion marker. The parser cannot detect external
truncation to empty bytes or a complete line by itself. Runner cancellation,
timeout, nonzero exit and truncation must therefore prevent successful parse
acceptance. The caller must treat any nonempty RustScan stderr as a failed or
partial discovery, retaining both raw files as evidence. The pinned greppable
macros emit no warnings; arbitrary diagnostics cannot prove an empty scan.
`RUST_LOG` can cause env_logger to emit stderr even on otherwise successful
execution; this conservatively fails discovery rather than interpreting logs.

## Fixture provenance and local package status (2026-11-18)

`tests/fixtures/rustscan/upstream-format-open.txt` is a **synthetic source-format
fixture**, manually constructed from the pinned print statement. It is not a
captured scan. The documentation IP is not a network target used in testing.
All current adapter tests are passive and perform no network scans.

Kali WSL APT metadata offered `rustscan=2.4.1-0kali1`, depending on `libc6 >= 2.39`
and `libgcc-s1 >= 4.2`. Simulation showed one new package, zero upgrades and zero
removals. Archive size: 1,669,108 bytes; installed size: 4,609 KiB. Package SHA-256:
`45ed0b818839efe71153d402a8473ad1718489954963b85f7199e38b5a184e06`.

The user approved installation of that exact package with `--no-install-recommends`.
The APT download failed with HTTP 503; official HTTPS attempts reset the connection,
and a subsequent official download endpoint returned an explicit organizational
web-policy block (`hacking` category). No package was installed, package sources
were not changed, and no attempt was made to bypass the block. Live loopback,
config isolation, repeated-port CLI and exact binary-banner acceptance remain
pending. Full Kali VM acceptance is also pending.
