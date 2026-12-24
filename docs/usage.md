# MERGEN v0.1.0-pilot Kullanım Kılavuzu

Bu kılavuz, Kali Linux x86_64 üzerinde özel pilot paketinin doğrulanması, kurulması ve çalıştırılması içindir.

## 1. Paket doğrulama ve açma

```sh
sha256sum -c mergen-0.1.0-pilot-linux-x86_64.tar.gz.sha256
tar -xzf mergen-0.1.0-pilot-linux-x86_64.tar.gz
cd mergen-0.1.0-pilot-linux-x86_64
sha256sum -c SHA256SUMS
```

Binary `./bin/mergen` konumundadır. İsterseniz `$HOME/.local/bin` veya `PATH` üzerindeki bir dizine kopyalayabilirsiniz.

## 1.5. Etkileşimli Terminal Arayüzü (TUI)

Parametre vermeden doğrudan `mergen` (veya `mergen tui`) çalıştırıldığında etkileşimli bir TTY üzerinde tam ekran TUI açılır ve doğrudan **`1: Yeni Tarama`** sekmesinde başlar. Parametreli çağrılar normal CLI olarak çalışır.

```sh
./bin/mergen
./bin/mergen tui
./bin/mergen --lang en tui
```

Sekmeler: `1: Yeni Tarama` (canlı kapsam doğrulamalı form + onay penceresi), `2: Canlı Akış` (görev durumu, süre ve iptal `[c]`), `3: Geçmiş` (`Özet`, `Port & Servis`, `HTTP & Dizin`, `CVE Adayları`, `Görev & Kanıt` alt sekmeleri ve `[e]` ile JSON dışa aktarma), `4: Sistem` (`doctor` envanteri). `l` tuşu anlık TR/EN dil değiştirir, `?` kısayol yardımını açar, `q` çıkar.

Standart CLI çıktıları yalnızca etkileşimli terminalde (TTY) ve `NO_COLOR` tanımlı değilken ANSI renklendirmesi kullanır.

## 1.6. Çevrimdışı CVE aday eşleştirme ve isteğe bağlı NVD SQLite DB

Repo ve binary boyutunu küçük tutmak için gömülü [cve-catalog.json](../config/cve-catalog.json) yalnızca 37 seçilmiş başlangıç kaydı içerir. Nmap aktif probla (`probed`) sürüm veya CPE bulduğunda, tarama **internete çıkmadan** gömülü katalog ve (kuruluysa) yerel SQLite NVD veritabanı (`cve.sqlite3`) ile eşleştirme yapar. Port tablosu tahminleri (`table`) asla CVE üretmez; tüm eşleşmeler `needs_verification` veya `potential` (kesin değil) olarak işaretlenir ve dağıtım backport uyarısı taşır. Hedef başına rapor en fazla 50 adayla sınırlandırılır.

İsteğe bağlı olarak resmi **NVD JSON 2.0** yıllık akışlarını ve **CISA KEV** listesini kendi bilgisayarınıza kurabilir, artımlı (SHA-256 doğrulamalı) güncelleyebilir veya istediğiniz an silebilirsiniz:

```sh
./bin/mergen cve status
./bin/mergen cve update --dry-run
./bin/mergen cve update                    # son 5 yıl NVD 2.0 + modified/recent + CISA KEV
./bin/mergen cve update --since 2020       # 2020'den bugüne + modified/recent + CISA KEV
./bin/mergen cve update --full             # 2002'den bugüne tüm NVD yıllık akışları
./bin/mergen cve update --source kev       # yalnız CISA KEV
./bin/mergen cve lookup openssh 8.2p1
./bin/mergen cve lookup openssh --limit 10
./bin/mergen cve lookup cpe:/a:apache:http_server:2.4.49
./bin/mergen cve lookup CVE-2023-38408
./bin/mergen cve import nvdcve-2.0-2026.json.gz   # .json, .json.gz, CISA KEV veya MERGEN kataloğu
./bin/mergen cve purge                     # yerel NVD SQLite DB ve ek dosyaları diskten siler
```

## 2. Önkoşul kontrolü ve kurulum

Önce sistemi değiştirmeyen önkoşul denetimini çalıştırın:

```sh
./bin/mergen doctor
```

`doctor`; platformu (`linux/x86_64`), `PATH` üzerindeki araç sürümlerini (`rustscan`, `nmap`, `feroxbuster`, `bwrap`, `curl`, `getent`), gerçek Bubblewrap user/PID namespace + Feroxbuster mount smoke testini, gömülü wordlist/lisans SHA-256 özetlerini, sistem CA dosyalarını ve veri dizini izinlerini doğrular.

Eksik paketleri incelemek ve onaylı olarak kurmak için:

```sh
./bin/mergen setup --dry-run
./bin/mergen setup          # etkileşimli onay
./bin/mergen setup --yes    # etkileşimsiz onay
```

`setup` yalnız `config/tool-compatibility.toml` manifestindeki uyumlu Kali APT sürümlerini kurar. Uyumsuz aday sürümler veya simüle edilen paket kaldırma (`Remv`) reddedilir. APT için otomatik rollback yoktur; yarıda kalan kurulumlarda `dpkg-query` öncesi/sonrası farkı raporlanır.

## 3. Tarama çalıştırma

```sh
# Önizleme (araç, DNS veya bağlantı başlatmaz)
./bin/mergen scan 192.0.2.10 --profile quick --dry-run

# Ağ taraması (IPv4/CIDR, en çok 256 benzersiz adres)
./bin/mergen scan 192.0.2.10 --profile standard --yes

# Belirli TCP port kümesi (RustScan keşif kümesini değiştirir)
./bin/mergen scan 127.0.0.1 --ports 18080,18081 --profile quick --task-timeout 20 --yes

# Doğrudan URL taraması (yalnız web yetkisi; port taraması başlatmaz)
./bin/mergen scan http://127.0.0.1:18080/app/ --profile standard --wordlist words.txt --http-rate 5 --task-timeout 60 --yes

# Kapsam dosyası ile
./bin/mergen scan --scope scope.toml --profile standard --yes

# Kendinden imzalı laboratuvar TLS sertifikası (iki web evresine de uygulanır)
./bin/mergen scan https://127.0.0.1:18443/ --profile quick --insecure-tls --yes
```

Önemli bayraklar:
- `--profile quick|standard`: `quick` ilk 1.000 port + Nmap + HTTP doğrulama; `standard` 1–65535 + Nmap + HTTP + izole Feroxbuster (başlangıç yoluna göre en çok 2 alt seviye).
- `--ports <list>`: yalnız açık IPv4 ağ hedefiyle kullanılır.
- `--wordlist <path>`: yalnız `standard` için yerel, en çok 1 MiB UTF-8 göreli yol listesi.
- `--http-rate 1..=5`: native HTTP ve Feroxbuster kelime hızı (varsayılan `5`). Her Ferox görevi normal başlangıç GET'ine ek 2 kullanıcı onaylı kontrol GET'i yapabilir.
- `--task-timeout 1..=1800`: bütçe üst sınırlarını saniye cinsinden daraltır.
- `--data-dir <path>`: özel geçmiş dizini. Varsayılan `XDG_DATA_HOME/mergen`, yoksa `$HOME/.local/share/mergen` (`0700` özel izinler).

## 4. Geçmiş, raporlar ve çıktı dili

Varsayılan terminal çıktıları (`doctor`, `setup`, `scan --dry-run`, tarama özeti, `scans list`, `scans show`) ilk kez kullananlar için okunabilir **Türkçe** olarak gösterilir (`TCP`, `HTTP`, `TLS`, `DNS`, `IPv4`, `SHA-256`, `JSON`, `wordlist`, `Bubblewrap` gibi teknik terimler korunur).

- Dil seçimi: `--lang tr|en` veya `MERGEN_LANG=tr|en` ortam değişkeni (varsayılan: `tr`).
- Makinece okunabilir JSON çıktısı: global `--json` bayrağı (`mergen doctor --json`, `mergen scans list --json`, vb.).
- Rapor dışa aktarma: `report` komutu varsayılan olarak Schema 1 `json` üretir; okunabilir metin için `--format text` kullanılabilir.

```sh
./bin/mergen scans list
./bin/mergen scans show <scan-id>
./bin/mergen report <scan-id> --format text
./bin/mergen report <scan-id> --format json --output report.json
./bin/mergen --lang en doctor
```

`--output` mevcut dosyanın üzerine yazmaz. Raporlar `schema_version: 1` kullanır; örnek rapor için [example-report.json](example-report.json) dosyasına bakın.

## 5. Çıkış kodları

| Kod | Anlam |
|---|---|
| `0` | Tamamlandı |
| `1` | Çalışma veya depolama hatası |
| `2` | Geçersiz girdi, uyumsuz araç veya eksik önkoşul |
| `3` | Kısmi tarama (zaman aşımı, çıktı sınırı, atlanan aşama veya karışık başarı) |
| `130` | Kullanıcı iptali (`SIGINT` veya onay reddi) |

## 6. Sınırlar ve güvenlik notları

- v0.1 uygulama düzeyinde kapsam kontrolü sağlar; kernel düzeyinde ağ çıkışı engelleme garantisi vermez. Bubblewrap yalnızca config ve DNS çözümleme izolasyonu sağlar.
- Açık port, HTTP `200` veya keşfedilen yol tek başına zafiyet değildir.
- Yönlendirmeler (3xx) kaydedilir fakat otomatik takip edilmez.
- IPv6 desteklenmez.
- Harici araçlara serbest argüman geçirilmez.
- Tarama verileri ve ham kanıtlar kullanıcıya özel `0700` izinli veri dizininde tutulur; sürüm paketine veya git deposuna eklenmez.
