# Small default web wordlist

`web-small.txt` is the exact 150-byte SecLists
`Discovery/Web-Content/common_directories.txt` file from commit
`8a7c5daa498962e240a52c9b29164174478ffe78` (tag `2025.3`), containing ten entries.
It is a deliberately small initial directory list, not comprehensive coverage.

- [Pinned original file](https://github.com/danielmiessler/SecLists/blob/8a7c5daa498962e240a52c9b29164174478ffe78/Discovery/Web-Content/common_directories.txt)
- File SHA-256: `e3f2670c51cdb50556916d650ba7b144c589c144912cbf598ae8b0d942247b7f`
- [Pinned MIT license](https://github.com/danielmiessler/SecLists/blob/8a7c5daa498962e240a52c9b29164174478ffe78/LICENSE)
- License copy: `SECLISTS-LICENSE.txt`, SHA-256
  `3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c`.

The existing Kali `seclists=2025.3-0kali1` copy was inspected first and had the
same file digest. Only the two small pinned upstream files were fetched to
establish exact source and license provenance; the collection was not vendored.
The package's older Debian copyright summary calls the collection CC BY-SA 3.0;
this attribution uses the MIT license at the pinned upstream commit.

Each task still scope-filters entries and snapshots approved bytes before
execution. The bundled file is not an exemption from scope/exclusion checks.
