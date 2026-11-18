# RustScan 2.4.1 adapter evidence

The targeted upstream release is `2.4.1`. Its pinned `Cargo.toml` actually keeps
package version `2.3.0`; `input.rs` derives the CLI banner from
`CARGO_PKG_VERSION`. Consequently the installed Kali package `2.4.1-0kali1`
reports `rustscan 2.3.0`. Release, distro package revision and reported version
are separate identities. The previous source-derived `2.4.1` banner assumption
was incorrect. Full pilot qualification remains **pending**.

The adapter preserves its existing exact `2.4.1` banner path. The exceptional
`2.3.0` path requires the SHA-256 of the specific tested Kali amd64 executable:
`09c357563970f1dbdcc63157adf529c2742ad3621abe7cae62e8930f38e1f274`.
Missing or different digests reject this reported version. This digest binds
compatibility claims to the tested build; it is not a security signature or a
general allowlist for all binaries reporting `2.3.0`. The caller must hash and
execute the same resolved executable path.

## Pinned primary sources

Tag `2.4.1` resolves to commit `b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803`
in the upstream repository (which redirects from RustScan/RustScan to
bee-san/RustScan).

- [Cargo.toml](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/Cargo.toml):
  release `2.4.1` still declares `version = "2.3.0"`.
- [main.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/main.rs):
  configuration is read before `--no-config` controls merging; greppable output
  emits one `IPv4 -> [port,port]` line for each host with open ports. Hosts with
  no open ports produce no result line.
- [input.rs](https://github.com/bee-san/RustScan/blob/b9d5cee67ae16db92ec6ab5ba3bd9c40a281a803/src/input.rs):
  supported switches, config merge behavior and clap-derived version banner.
  `--range` accepts one inclusive range; `--ports` is a comma-delimited
  `Vec<u16>`. Repeated `--ports` uses clap's append behavior for vector fields;
  the captured Kali loopback run verifies this behavior.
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
Adapter regression tests are passive and perform no network scans. The
`captured-kali-2.4.1` subdirectory is separate real-tool evidence; its
`provenance.json` records argv, exit codes, both stream hashes, executable hash,
package identity and an independently measured listener inventory.

Kali WSL APT metadata offered `rustscan=2.4.1-0kali1`, depending on `libc6 >= 2.39`
and `libgcc-s1 >= 4.2`. Simulation showed one new package, zero upgrades and zero
removals. Archive size: 1,669,108 bytes; installed size: 4,609 KiB. Package SHA-256:
`45ed0b818839efe71153d402a8473ad1718489954963b85f7199e38b5a184e06`.

An earlier agent installation attempt failed with HTTP 503 and an explicit
organizational web-policy block. No bypass was attempted. Subsequently the user
installed the package. On 2026-11-18 the installed `/usr/bin/rustscan` resolved to
itself, `dpkg-query` reported `2.4.1-0kali1` amd64, and `dpkg -V rustscan` returned
0 with both streams empty. Local APT policy listed that same installed/candidate
revision from `http.kali.org/kali kali-rolling/main`. The local package changelog
matches the [official Kali packaging changelog](https://gitlab.com/kalilinux/packages/rustscan/-/blob/kali/master/debian/changelog)
(`2.4.1-0kali1`, initial release). This records local package provenance; it does
not independently authenticate a package archive, which was no longer cached.

Real-tool behavior was measured only against `127.0.0.1`: temporary Python HTTP
on 18080 and private-config OpenSSH on 12222, with adjacent 18081 independently
confirmed non-listening. Direct sockets verified HTTP status and SSH banner
before RustScan was run. RustScan returned exactly the two open ports with sparse
ports and repeated `--ports`; `--range 18080-18081` returned only 18080. A separate
18081 scan exited 0 with both streams empty. This empty result means no observed
open ports, not a general reachability or closed-port proof.

A temporary HOME containing malformed `.rustscan.toml` did not affect the
adapter's `--config-path /dev/null` runs. The control run retained `--no-config`
but omitted `--config-path`; it exited 1 with a configuration parse error, before
target scanning. All successful captures used `--greppable --scripts none
--no-config --config-path /dev/null --batch-size 64`; stderr was empty. All
temporary listeners were terminated and verified absent. No global service,
global config, package source or package installation was changed by these tests.
The standard `1-65535` argument is unit-tested; the real range test deliberately
used two loopback ports, not a full 65,535-port network scan.

## Integrated development acceptance

Integration commit `8fef05a` was built and tested with the same installed
RustScan identity and Nmap 7.991. A loopback scan with the explicit authorized
ports `12222,18080,18081` and 30-second task budgets completed as `scan-wS18Qn`
with process exit 0 in 6.294 seconds. RustScan found 12222 and 18080; only these
two ports reached Nmap. Nmap identified `ssh` on 12222 and `http` on 18080 with
`method: probed`; no observation or service was invented for 18081. There were
two tasks and four raw evidence records. Task dependencies, source evidence,
observation references and all file hashes were verified. The SQLite snapshot,
history detail and exported JSON matched; history listing matched the scan.
The reloaded report preserved executable `/usr/bin/rustscan`, reported version
`2.3.0`, and the package/digest qualification in discovery `Task.detail`.

With a one-second task budget, `scan-AnSYHh` ended `partial`, process exit 3,
in 1.129 seconds. Discovery succeeded and retained its two open-port
observations; Nmap timed out without producing service observations. Its raw
stdout/stderr remained hashed and explicitly truncated. Reload and export
again matched the SQLite snapshot. The inner process exit codes were captured
directly by the test harness, independently of the outer command wrapper.
Temporary HTTP/SSH listeners were terminated and verified absent after testing.

Runtime SQLite, reports, logs and verification summary were retained only under
`/tmp/mergen-p2-e2e-t8n6nxv7`, not committed as fixtures. The integration binary's
SHA-256 was `10a90025622962c22f5c76d8aefd1a1de704ccb9ae9d04f86f94b061f49dcf5d`.
An initial harness assertion incorrectly disallowed the expected timeout
truncation flag; correcting that expectation required no product change.
Full Kali VM and PLAN's Nmap 7.99 acceptance remain pending. No full-port
network scan, remote target scan, package installation or P5 pilot claim is
part of this development acceptance.
