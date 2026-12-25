# Curated default web wordlist

`web-small.txt` is MERGEN's curated 2,767-byte default web discovery wordlist
containing **347** high-signal relative paths (admin/auth panels, APIs, OpenAPI/GraphQL,
`.well-known`, configs/backups, uploads/static/assets, common CMS/framework routes,
and common REST resources). It is released under the project's MIT license.

- File SHA-256: `1bdfc0c88acf4f4030acf573a18ab456416acd2cc7e609c6a439de5aa75047b4`
- Entries: 347 unique LF-terminated safe relative paths
- Compatible with `scope::child_url` (no leading slashes, no `.` / `..` segments)
- License copy: `SECLISTS-LICENSE.txt`, SHA-256
  `3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c` (retained for
  bundled attribution integrity in `doctor`).

For deeper lab engagements, pass a larger local list with `--wordlist /usr/share/seclists/Discovery/Web-Content/common.txt` (up to 1 MiB).
Each task still scope-filters entries and snapshots approved bytes before
execution. The bundled file is not an exemption from scope/exclusion checks.
