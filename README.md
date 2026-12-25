# MERGEN

**Yetkili güvenlik değerlendirmeleri için kanıtlı keşif, çevrimdışı CVE önceliklendirme ve raporlama aracı.**

MERGEN, Kali Linux x86_64 hedeflenerek **Rust** ile geliştirilmiş bir terminal uygulamasıdır (CLI + tam ekran **Ratatui TUI**). RustScan → Nmap → HTTP doğrulama → izole Feroxbuster dizin keşfi zincirini katı kapsam kuralları ve SHA-256 ham kanıt bütünlüğüyle yürütür; ardından elde edilen `probed` servis sürümleri üzerinden **internete çıkmadan** CVE adaylarını (KEV, EPSS ve Debian backport elemesiyle) önceliklendirir.

> [!IMPORTANT]
> **Yalnızca Yetkili Kullanım (Authorized Use Only):** MERGEN sadece açık yazılı izinle yürütülen laboratuvar ve yetkili sızma testi çalışmaları içindir. İstismar (exploitation), parola kırma veya payload gönderme özelliği içermez.

---

## MERGEN Nedir, Ne Yapmaz?

| Yapar | Bilinçli Olarak Yapmaz |
|---|---|
| Kapsamlı (`allow`/`exclude`) TCP port keşfi (RustScan) ve hafif servis tespiti (Nmap) | Exploit / PoC çalıştırma |
| `probed` (aktif prob) ile `table` (tablo tahmini) servis ayrımı | Parola kırma / brute-force |
| DNS IPv4 pin'i, redirect izlemeyen native HTTP doğrulama ve soft-404 filtreli izole Feroxbuster | Yönlendirme (3xx) veya link takip etme |
| Ek istek atmadan HTTP güvenlik başlıkları, teknoloji başlıkları ve `Set-Cookie` bayrak denetimi | Ham çerez değerlerini saklama |
| İsteğe bağlı pasif Nmap betikleri (`http-title`, `ssl-cert`, `ssh2-enum-algos`) | Agresif/istismar NSE betikleri |
| Çevrimdışı CVE aday eşleştirmesi + isteğe bağlı NVD 2.0, CISA KEV, EPSS ve Debian backport SQLite DB | Tarama sırasında dış ağa sorgu atma |
| Schema 1 JSON, tek dosyalık çevrimdışı **HTML**, **Markdown**, metin rapor ve `scans diff` fark analizi | IPv6 keşfi |

---

## Öne Çıkan Özellikler

- **5 Sekmeli Etkileşimli TUI:** Parametre vermeden `mergen` yazıldığında doğrudan **`1: Yeni Tarama`** sekmesinde açılır; parametreli çağrılar klasik CLI olarak çalışır.
- **Türkçe-öncelikli & Çok Dilli Çıktı:** Varsayılan arayüz Türkçedir (`TCP`, `HTTP`, `TLS`, `DNS`, `CPE`, `EPSS` gibi teknik terimler korunur). `--lang en` veya `MERGEN_LANG=en` ile İngilizce, global `--json` ile makinece okunabilir JSON alınır. TTY üzerinde otomatik renklendirilir (`NO_COLOR=1` ile kapatılabilir).
- **Şişmeyen İsteğe Bağlı CVE Motoru:** Repo ve binary küçük tutulur (gömülü başlangıç kataloğu **37** kayıt). Kullanıcı istediğinde `mergen cve update` ile resmi **NVD JSON 2.0**, **CISA KEV**, **EPSS** ve **Debian Security Tracker** verilerini yerel `<veri_dizini>/cve.sqlite3` içine akış halinde kurar; `mergen cve purge` ile tek komutla temizler.
- **Tekrarlanabilirlik & Retest:** Kayıtlı tarama şablonları (`mergen presets`), yarıda kalan çok hedefli taramaları sürdürme (`--resume`), SHA-256 ham kanıt doğrulaması ve iki tarama arası fark raporu (`mergen scans diff`).

---

## Kurulum (Kali Linux x86_64)

### 1. Kaynaktan derleme

Toolchain sürümü [rust-toolchain.toml](rust-toolchain.toml) içinde sabittir (`Rust 1.100.0`).

```sh
git clone https://github.com/sahleplee/MERGEN.git
cd MERGEN
cargo +1.100.0 build --release --locked
sudo install -m 0755 target/release/mergen /usr/local/bin/mergen
```

### 2. Önkoşul kontrolü ve araç kurulumu

```sh
mergen doctor            # salt okunur ortam, sürüm, hash ve Bubblewrap smoke testi
mergen setup --dry-run   # eksik Kali APT paketlerini ve planı göster
mergen setup             # onaylı kurulum (--yes ile etkileşimsiz)
```

---

## Hızlı Başlangıç

### Tam ekran TUI

```sh
mergen              # doğrudan 1: Yeni Tarama sekmesinde açılır (TTY gerekir)
mergen --lang en    # İngilizce TUI
```

| Sekme | İçerik ve Temel Kısayollar |
|---|---|
| `1: Yeni Tarama` | Canlı kapsam doğrulamalı form, pasif betik seçeneği, `[p]` şablon yükle, `[w]` kaydet, `[s]` onay & başlat |
| `2: Canlı Akış` | Görev durumları, süreler, günlükler, `[c]` iptal |
| `3: Geçmiş` | `Özet`, `Port & Servis`, `HTTP & Dizin` (404/soft-404 filtreli), `CVE Adayları`, `Görev & Kanıt`; `[e]` JSON, `[h]` HTML, `[m]` Markdown, `[n]` forma yükle, `[b]`/`[d]` fark analizi, `[x]` sil |
| `4: Sistem` | `doctor` araç envanteri, Bubblewrap/CA/veri dizini durumu ve CVE DB özeti (`[r]` yenile) |
| `5: CVE` | Gömülü + SQLite üzerinde canlı arama (`/` veya `Enter`), detay kartı, `[u]` güncelle, `[x]` sil |

Genel kısayollar: `1–5` / `Tab` sekme geçişi, `l` TR/EN dil değiştir, `?` yardım penceresi, `q` / `Ctrl+C` çıkış.

### CLI örnekleri

```sh
# Önizleme (araç, DNS veya ağ bağlantısı başlatmaz)
mergen scan 127.0.0.1 --profile quick --dry-run

# Tek hedef veya belirli port kümesi taraması
mergen scan 127.0.0.1 --ports 22,8080 --profile quick --yes

# Kapsam dosyası + isteğe bağlı pasif Nmap betikleri
mergen scan --scope scope.toml --profile standard --passive-scripts --yes

# Doğrudan URL taraması (yalnız web yetkisi; port taraması başlatmaz)
mergen scan http://127.0.0.1:8080/app/ --profile standard --wordlist words.txt --http-rate 20 --yes

# Hız ayarı: RustScan batch boyutu (64..=4500, varsayılan 1500) ve HTTP hızı (1..=50/sn, varsayılan 20)
mergen scan 127.0.0.1 --profile standard --batch-size 1500 --http-rate 20 --yes

# Kendinden imzalı laboratuvar TLS sertifikası
mergen scan https://127.0.0.1:8443/ --profile quick --insecure-tls --yes

# Yarıda kalan veya kısmi biten çok hedefli taramayı sürdürme
mergen scan --resume <scan-id> --yes

# Kayıtlı şablonlar (presets)
mergen presets save lab-web 127.0.0.1 --profile quick --ports 8080 --passive-scripts
mergen presets list
mergen scan --preset lab-web --yes

# Çevrimdışı CVE veritabanı ve isteğe bağlı beslemeler
mergen cve status
mergen cve update --dry-run
mergen cve update                         # son 5 yıl NVD 2.0 + modified/recent + KEV + EPSS + Debian
mergen cve update --full                  # 2002'den bugüne tüm NVD yıllık akışları
mergen cve update --source epss           # yalnız EPSS skorları
mergen cve update --source debian         # yalnız Debian Security Tracker
mergen cve lookup openssh 8.2p1
mergen cve lookup CVE-2021-41773
mergen cve import nvdcve-2.0-2026.json.gz # .json, .json.gz, .csv, .csv.gz, KEV veya Debian JSON
mergen cve purge                          # yerel SQLite DB ve ek CVE dosyalarını sil

# Geçmiş, fark analizi, silme ve rapor dışa aktarımı (mevcut dosyanın üzerine yazılmaz)
mergen scans list
mergen scans show <scan-id>
mergen scans diff <eski-id> <yeni-id>
mergen scans delete <scan-id>          # onay ister (--yes ile etkileşimsiz)
mergen scans delete --all              # tüm geçmişi ve kanıt klasörlerini siler
mergen report <scan-id> --format html --output rapor.html
mergen report <scan-id> --format md --output rapor.md
mergen report <scan-id> --format json --output rapor.json
```

---

## Mimari ve Güvenlik Sınırları

- **Veri dizini:** Varsayılan `XDG_DATA_HOME/mergen`, yoksa `$HOME/.local/share/mergen` (`0700` dizin, `0600` dosyalar). `--data-dir` ile değiştirilebilir.
- **İzolasyon:** `bubblewrap`, Feroxbuster çalışırken kullanıcı yapılandırma dosyalarını ve DNS çözümlemesini gizler. Kapsam kontrolü uygulama düzeyindedir; çekirdek düzeyinde tam ağ çıkışı engelleme garantisi vermez.
- **Kanıt bütünlüğü:** Her aracın ham çıktısı SHA-256 özetiyle SQLite geçmişine (`scans.sqlite3`) bağlanır.
- **Rapor şeması:** `schema_version: 1` geriye dönük uyumludur. Örnek rapor: [docs/example-report.json](docs/example-report.json).

---

## Geliştirme ve Test

```sh
cargo +1.100.0 fmt --all -- --check
cargo +1.100.0 clippy --locked --all-targets -- -D warnings
cargo +1.100.0 test --locked
```

Pilot sürüm arşivi (`dist/mergen-0.1.0-pilot-linux-x86_64.tar.gz`) üretmek için:

```sh
sh scripts/package-pilot.sh
```

---

## Dokümantasyon

- Kullanım kılavuzu: [docs/usage.md](docs/usage.md)
- CLI ve kapsam sözleşmeleri: [docs/contracts.md](docs/contracts.md)
- Alt süreç yürütücü notları: [docs/runner.md](docs/runner.md)
- Güvenlik politikası: [SECURITY.md](SECURITY.md)
- Üçüncü taraf lisanslar ve Nmap NPSL notu: [docs/licenses.md](docs/licenses.md)
- Geliştirme durumu ve pilot kabul kayıtları: [docs/status.md](docs/status.md), [docs/p5.md](docs/p5.md)

---

## Lisans ve Üçüncü Taraf Araçlar

MERGEN kaynak kodu **[MIT Lisansı](LICENSE)** altında sunulmaktadır.

MERGEN; `rustscan` (GPL-3.0), `nmap` (**NPSL**), `feroxbuster` (MIT), `bubblewrap` (LGPL-2.0+), `curl` ve `getent` (LGPL-2.1+) araçlarını **pakete gömmez** — yalnızca kullanıcının sisteminde ayrı olarak kurulu ikili dosyaları çağırır. Kamuya açık veya ticari yeniden dağıtım öncesinde özellikle **Nmap NPSL** koşulları için [docs/licenses.md](docs/licenses.md) belgesindeki notları inceleyin.
