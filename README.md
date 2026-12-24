# MERGEN

MERGEN, yetkili güvenlik değerlendirmeleri için Rust CLI'sidir. Hedef platform Kali Linux x86_64'tür. RustScan → Nmap → HTTP doğrulama ve standard profilde Feroxbuster dizin keşfi sunar. Yerel WSL geliştirme kabulü tam Kali VM pilotundan ayrıdır.

## Derleme ve kontroller

Depoyu klonladıktan sonra kök dizinde sabit Rust 1.100.0 toolchain'i ve `Cargo.lock` ile:

```sh
cargo +1.100.0 check --locked
cargo +1.100.0 test --locked
cargo +1.100.0 fmt --all -- --check
cargo +1.100.0 clippy --locked --all-targets -- -D warnings
```

Sürüm `rust-toolchain.toml` içinde sabittir.

Bu WSL geliştirme oturumunda toolchain sistem geneline kurulmadı; geçici kopya yalnız mevcutsa kullanılabilir:

```sh
export CARGO_HOME=/tmp/mergen-dev/cargo
export RUSTUP_HOME=/tmp/mergen-dev/rustup
export PATH="$CARGO_HOME/bin:$PATH"
```

Bu dizinler yeniden başlatmadan sonra bulunmayabilir. Yoksa Rust'ı [resmi rustup kurulumundan](https://rustup.rs/) kurun; depo yine 1.100.0 sürümünü sabitler.

## P2 ağ keşfi

IPv4/CIDR kapsamındaki hedeflerde önce RustScan port keşfi, ardından yalnız bulunan TCP portlarında hafif Nmap servis tespiti yapılır. `quick` sürümlenmiş ilk 1.000 portu, `standard` 1–65535 portunu keşfeder. `--ports` verilirse bu keşif kümesini değiştirir; P1'deki doğrudan Nmap port listesi anlamını artık taşımaz. Etkileşimsiz kullanımda `--yes` gerekir. Araç çalıştırmayan önizleme:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --profile quick --dry-run
```

Gerekli araçlar kurulu ve desteklenen sürümdeyse, yerel HTTP dinleyicisiyle sınırlı bir deneme için ilk terminalde:

```sh
python3 -m http.server 18080 --bind 127.0.0.1
```

İkinci terminalde:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --ports 18080,18081 --profile quick --task-timeout 20 --yes
```

Hedefler sırayla işlenir; aynı anda bir ağ görevi çalışır. RustScan'in başarılı boş keşfi Nmap başlatmaz. Büyük port kümeleri Nmap gruplarına bölünürse hedef başına tek ortak servis tespiti bütçesini paylaşır; süre dolduğunda yeni grup başlatılmaz. Bir hedefin araç hatası diğer hedefleri engellemez; bulunan portlar, başarılı servis sonuçları ve ham kanıtlar korunur. Süre/çıktı sınırı veya karışık başarı `partial` durumudur. Port numarası servis kimliği sayılmaz; `table` tahmini ve `probed` tanımlama raporda ayrılır.

Kali paketi `2.4.1-0kali1`, upstream sürüm `2.4.1` kaynaklarındaki Cargo sürümü nedeniyle `2.3.0` bildirir. Genel bir `2.3.0` izni verilmez: yalnız bu bildirimi ve doğrulanmış Kali executable SHA-256 değerini birlikte taşıyan build desteklenir. Hash, bu build'in uyumluluk kimliğidir; güvenlik imzası değildir. Tarihsel P2 teslimatında 83 otomasyon testi ve gerçek RustScan → Nmap loopback kabulü geçti: HTTP/SSH servisleri kanıtla tanımlandı; timeout denemesi keşif sonuçlarını koruyup kısmi sonuç verdi. Nmap 7.991 geliştirme sürümüdür; hedef Nmap 7.99 uyumluluğu bekliyor.

Doğrulanmış HTTP(S) servisleri web akışına kaynak kanıtıyla bağlanır; yalnız port numarası veya tablo tahmini yeterli değildir. `doctor` ve `setup` P4 kapsamında eklendi ([P4 notları](docs/p4.md)); tam Kali VM pilotu P5'tir. Önceki ağ kabulü [P2 notlarında](docs/p2.md), tarihsel ölçümler [P1 notlarında](docs/p1.md) yer alır.

## Web ve dizin keşfi

URL/hostname yalnız web yetkisi verir; ayrıca IPv4/CIDR olmadan port taraması başlatmaz. Başlangıç yolu, exclusions ve IPv4 pin'i korunur; Host/TLS SNI değişmez. Redirect ve linkler takip edilmez. `quick` HTTP doğrular; `standard` uygun dizinleri başlangıç yoluna göre en çok iki alt seviyeye kadar keşfeder.

Yerel sunucu çalışırken doğrulanmış CLI biçimi:

```sh
cargo +1.100.0 run --locked -- scan http://127.0.0.1:19080/ --profile quick --yes
```

Standard örneği:

```sh
printf 'known\nmissing\ndir/\n' > words.txt
cargo +1.100.0 run --locked -- scan http://127.0.0.1:19080/app/ --profile standard --wordlist words.txt --http-rate 5 --task-timeout 60 --yes
```

Son WSL kabulünde 115 test ve ayrıca iki gerçek izolasyon testi geçti. Gerçek URL standard ve RustScan → Nmap → HTTP → Ferox taramaları exit 0 verdi; geçmiş/JSON/kanıt hash'leri eşleşti. Bu yerel geliştirme kabulüdür; tam Kali VM pilotu P5'tir.

Varsayılan küçük SecLists listesi veya standard için `--wordlist words.txt` kullanılır. `--http-rate` 1–5'tir. Her Ferox görevinde normal başlangıç GET'ine ek iki kullanıcı onaylı kontrol isteği önizleme/raporda açıklanır; sonra kelimeler seçilen hızda taranır. Native istekler aynı origin süre/hız bütçesinde, Ferox evreleri arasında bir saniyelik bariyerle yürür. TLS doğrulaması açıktır; `--insecure-tls` tüm web evrelerine uygulanır. İzolasyon önkoşulu başarısızsa HTTP korunur, dizin aşaması gerekçeli kısmi kalır. Güncel kabul kaydı ve sınırlar [P3 notlarındadır](docs/p3.md).

## Kurulum ve önkoşul kontrolü

`mergen doctor` salt okunur şekilde araç sürümlerini, RustScan Kali build kimliğini, gerçek Bubblewrap mount/namespace izolasyonunu, gömülü wordlist/lisans SHA-256 özetlerini, CA bundle'ı ve veri dizini izinlerini doğrular.

```sh
mergen doctor
mergen setup --dry-run
mergen setup --yes
```

`mergen setup` yalnız manifestte tanımlı uyumlu Kali APT sürümlerini kurar; uyumlu paketler zaten kuruluysa değişiklik yapmadan `already_satisfied` döner. Ayrıntılar [P4 notlarındadır](docs/p4.md).

## Pilot paketleme ve belgeler

Release pilot arşivini (`dist/mergen-0.1.0-pilot-linux-x86_64.tar.gz` ve `.sha256`) üretmek için:

```sh
sh scripts/package-pilot.sh
```

- Kullanım kılavuzu: [docs/usage.md](docs/usage.md)
- Üçüncü taraf lisans ve Nmap NPSL notları: [docs/licenses.md](docs/licenses.md)
- Örnek Schema 1 rapor: [docs/example-report.json](docs/example-report.json)
- 3 tekrarlı pilot kabul kaydı: [docs/p5.md](docs/p5.md)

## Etkileşimli TUI, CLI ve çevrimdışı CVE adayları

Parametre vermeden `mergen` (veya `mergen tui`) çalıştırmak tam ekran TUI'yi doğrudan **`1: Yeni Tarama`** sekmesinde açar (TTY gerektirir). Parametreli çağrılar CLI olarak çalışır.

```sh
mergen                                     # tam ekran TUI (1: Yeni Tarama)
mergen cve status                          # gömülü + SQLite NVD/KEV/EPSS/Debian durumu
mergen cve update                          # son 5 yıl NVD 2.0 + KEV + EPSS + Debian kur/güncelle
mergen cve update --source epss|debian|kev # tek kaynak güncelleme
mergen cve lookup openssh 8.2p1
mergen cve purge                           # yerel SQLite DB ve ek dosyaları temizle
mergen scans diff <eski-id> <yeni-id>      # iki tarama arası port/servis/dizin/CVE farkı
mergen report <id> --format html --output rapor.html
mergen presets save lab-web 127.0.0.1 --profile quick --passive-scripts
mergen scan --preset lab-web --yes
mergen scan --resume <scan-id> --yes       # yarıda kalan çok hedefli taramayı sürdür
```

Sekmeler: `1: Yeni Tarama`, `2: Canlı Akış`, `3: Geçmiş` (HTML/MD/JSON aktarma, tekrar çalıştırma, fark analizi), `4: Sistem`, `5: CVE` (arama, detay, güncelleme/silme). `l` tuşuyla TR/EN değiştirilir, `?` yardım açar, `q` çıkar. Nmap'in yalnız aktif probla (`probed`) doğruladığı sürüm/CPE kayıtları çevrimdışı gömülü katalog (37 kayıt) ve isteğe bağlı yerel SQLite veritabanıyla (`cve.sqlite3`, NVD 2.0 + KEV + EPSS + Debian backport) eşleştirilip raporlanır; tarama sırasında internete çıkılmaz. Native HTTP yanıtlarından ek istek yapılmadan güvenlik başlıkları, teknoloji başlıkları ve çerez bayrak eksiklikleri (değer saklanmadan) çıkarılır; `--passive-scripts` ile isteğe bağlı salt-okunur Nmap betikleri (`http-title,ssl-cert,ssh2-enum-algos`) eklenir.

## Geçmiş, raporlar ve dil desteği

Terminal çıktıları varsayılan olarak okunabilir **Türkçe**dir. İngilizce için `--lang en` (veya `MERGEN_LANG=en`), makinece okunabilir JSON için global `--json` bayrağı kullanılır.

`mergen scans list`, `mergen scans show <scan-id>`, `mergen scans diff <eski> <yeni>` ve `mergen report <scan-id> --format json|text|html|md` saklanan raporları gösterir (`report` varsayılanı Schema 1 `json`'dur). Dosyaya dışa aktarma için `--output rapor.html` kullanılır; mevcut dosyanın üzerine yazılmaz. `--data-dir` özel veri dizinini seçer. Varsayılan `XDG_DATA_HOME/mergen`, yoksa `$HOME/.local/share/mergen` olur. Raporlar `schema_version: 1` kullanır; kanıt yolları veri dizinine görelidir.

CLI ve kapsam kuralları [sözleşmelerde](docs/contracts.md), aşamalar [durum sayfasında](docs/status.md) açıklanır.
