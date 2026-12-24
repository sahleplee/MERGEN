# Üçüncü Taraf Lisans İncelemesi (v0.1.0-pilot)

Bu belge `PLAN.md` Bölüm 5 uyarınca MERGEN `v0.1.0-pilot` için kullanılan bağımlılıkların ve harici araçların lisans durumunu özetler. **Bu belge hukuki danışmanlık değildir**; kamuya açık veya ticari dağıtım öncesinde formal hukuk incelemesi yapılmalıdır.

## 1. MERGEN Rust bağımlılıkları (`Cargo.toml` / `Cargo.lock`)

MERGEN tek Rust binary'si olarak aşağıdaki doğrudan crate'lerle derlenir (tam sürüm ve geçişli bağımlılıklar `Cargo.lock` içinde sabittir):

- `clap` (MIT / Apache-2.0)
- `crossterm` (MIT)
- `quick-xml` (MIT)
- `ratatui` (MIT)
- `rusqlite` (`bundled` SQLite — MIT; gömülü SQLite kamu malıdır)
- `serde`, `serde_json` (MIT / Apache-2.0)
- `toml` (MIT / Apache-2.0)
- `tempfile` (MIT / Apache-2.0)
- `time` (MIT / Apache-2.0)
- `url` (MIT / Apache-2.0)
- `tokio` (MIT)
- `sha2` (MIT / Apache-2.0)
- `libc` (MIT / Apache-2.0, yalnız Unix hedefler)

## 2. Gömülü wordlist ve lisans

- `config/web-small.txt`: SecLists commit `8a7c5daa498962e240a52c9b29164174478ffe78` (etiket `2025.3`) içindeki `Discovery/Web-Content/common_directories.txt` (150 bayt, 10 girdi, SHA-256 `e3f2670c51cdb50556916d650ba7b144c589c144912cbf598ae8b0d942247b7f`).
- Lisans metni: `config/SECLISTS-LICENSE.txt` (MIT, SHA-256 `3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c`).
- Kayıt ayrıntıları: `config/web-small.provenance.md`.

## 3. Harici Kali APT araçları (pakete gömülmez)

Bu araçlar MERGEN sürüm paketine gömülmez; kullanıcının onayladığı `mergen setup` veya sistem paket yöneticisi üzerinden Kali APT kaynaklarından kurulur:

| Araç / Paket | Lisans | Not |
|---|---|---|
| `rustscan` (`2.4.1-0kali1`) | GPL-3.0 | Harici süreç olarak çağrılır; binary MERGEN paketinde yer almaz. |
| `feroxbuster` (`2.13.1-0kali3`) | MIT | Harici süreç olarak Bubblewrap içinde çağrılır. |
| `bubblewrap` (`0.13.1-1`) | LGPL-2.0+ | Harici süreç olarak config/DNS izolasyonu için çağrılır. |
| `curl` (`8.22.0-1`) | curl lisansı (MIT benzeri) | Harici süreç olarak HTTP doğrulama için çağrılır. |
| `libc-bin` (`getent`) | LGPL-2.1+ | Sistem IPv4 çözümleme yardımcısı. |
| `ca-certificates` | Çeşitli (Mozilla MPL-2.0 / Debian) | Sistem TLS güven deposu. |
| `nmap` (`7.99` hedef / `7.991` dev) | **NPSL (Nmap Public Source License)** | Aşağıdaki kritik nota bakın. |

## 4. Nmap NPSL uyarısı

> **Önemli:** Nmap'in **NPSL** koşulları, bir aracın Nmap'i yalnızca harici süreç (subprocess) olarak çağırmasının lisans yükümlülüklerini kendiliğinden ortadan kaldırdığı varsayımıyla geçiştirilemez ([Nmap lisans koşulları](https://nmap.org/book/man-legal.html)).

Bu nedenle MERGEN `v0.1.0-pilot`:
- **Yalnızca özel/kurum içi laboratuvar pilotu** kapsamında tutulur.
- Kamuya açık dağıtım, SaaS sunumu veya ticari paketleme öncesinde Nmap NPSL ve diğer GPL/LGPL yükümlülükleri için ayrıca hukuki inceleme yapılacaktır.
