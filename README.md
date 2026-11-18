# MERGEN

MERGEN, yetkili güvenlik değerlendirmeleri için Rust CLI'sidir. Hedef platform Kali Linux x86_64'tür. P2, RustScan port keşfini Nmap servis tespitine bağlar ve gerçek araçlarla yerel WSL geliştirme kabulünü geçti. Tam Kali VM pilot kabulü henüz yapılmadı.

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

Kali paketi `2.4.1-0kali1`, upstream sürüm `2.4.1` kaynaklarındaki Cargo sürümü nedeniyle `2.3.0` bildirir. Genel bir `2.3.0` izni verilmez: yalnız bu bildirimi ve doğrulanmış Kali executable SHA-256 değerini birlikte taşıyan build desteklenir. Hash, bu build'in uyumluluk kimliğidir; güvenlik imzası değildir. 83 otomasyon testi ve gerçek RustScan → Nmap loopback kabulü geçti: HTTP/SSH servisleri kanıtla tanımlandı; timeout denemesi keşif sonuçlarını koruyup kısmi sonuç verdi. Nmap 7.991 geliştirme sürümüdür; hedef Nmap 7.99 uyumluluğu bekliyor.

Web/hostname kapsamı ve web seçenekleri canlı P2 taramasında açıkça reddedilir. HTTP doğrulama, DNS sabitleme ve dizin keşfi P3; `doctor` ve `setup` P4; tam Kali VM pilotu P5'tir. Otomatik kurulum henüz yoktur. Mevcut davranış ve doğrulama sınırları [P2 notlarında](docs/p2.md), tarihsel ölçümler [P1 kabul notlarında](docs/p1.md) yer alır.

## Geçmiş ve raporlar

`mergen scans list`, `mergen scans show <scan-id>` ve `mergen report <scan-id> --format json` saklanan raporları gösterir. Dosyaya dışa aktarma için `--output report.json` kullanılır; mevcut dosyanın üzerine yazılmaz. `--data-dir` özel veri dizinini seçer. Varsayılan `XDG_DATA_HOME/mergen`, yoksa `$HOME/.local/share/mergen` olur. Raporlar `schema_version: 1` kullanır; kanıt yolları veri dizinine görelidir.

CLI ve kapsam kuralları [sözleşmelerde](docs/contracts.md), aşamalar [durum sayfasında](docs/status.md) açıklanır.
