# MERGEN

MERGEN, yetkili güvenlik değerlendirmeleri için Rust CLI'sidir. İlk hedef Kali Linux x86_64'tür. Geliştirme P1 entegrasyonunda; mevcut main'de kuru önizleme, yerel geçmiş/rapor altyapısı, süreç yürütücüsü ve Nmap XML ayrıştırıcısı var. Gerçek tarama akışı henüz main'de yoktur.

## Derleme ve kontroller

Depoyu klonladıktan sonra kök dizinde Rust 1.100.0 ve kilitli `Cargo.lock` ile:

```sh
cargo +1.100.0 check --locked
cargo +1.100.0 test --locked
cargo +1.100.0 fmt --all -- --check
cargo +1.100.0 clippy --locked --all-targets -- -D warnings
```

Toolchain sürümü `rust-toolchain.toml` içinde sabittir.

## Şu anki CLI

`scan --dry-run` kapsamı, profili ve limitleri JSON olarak gösterir; ağ isteği veya alt süreç başlatmaz. Örnek:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --ports 18080,18081 --profile quick --dry-run
```

`quick` ve `standard` profil limitleri tanımlıdır; tam keşif akışı P2/P3'te tamamlanacaktır. Bugünkü main gerçek `scan` için 2 koduyla `unavailable` döner. `doctor`, `setup`, RustScan port keşfi ve web keşfi de henüz kullanılamaz.

P1 canlı tarama entegrasyonu için hedeflenen örnek, kabul testleri geçip entegrasyon main'e alındıktan sonra kullanılacaktır. Ayrı bir terminalde yerel HTTP hedefi başlatın:

```sh
python3 -m http.server 18080 --bind 127.0.0.1
```

Diğer terminalde planlanan komut:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --ports 18080,18081 --profile quick --yes
```

Canlı taramada tek IPv4 hedefi ve açıkça belirtilen portlar kullanılacak; etkileşimsiz çalıştırma için `--yes` gerekecek. Serbest Nmap argümanları aktarılmayacak. Bu komut mevcut main'de henüz çalışır bir tarama başlatmaz.

## Geçmiş ve raporlar

`mergen scans list`, `mergen scans show <scan-id>` ve `mergen report <scan-id> --format json` kayıtlı raporlarla kullanılabilir. `--data-dir` veri dizinini seçer. Varsayılan yol, `XDG_DATA_HOME/mergen`; `XDG_DATA_HOME` ayarlı değilse `$HOME/.local/share/mergen` olur. Dizin ve veritabanı yerel kullanıcıya özel izinlerle oluşturulur. Rapor şeması `schema_version: 1`'dir; dosyaya rapor yazma mevcut dosyanın üzerine yazmaz. Entegrasyon tamamlanana kadar main üzerinden yeni tarama kaydı üretilmez.

CLI, kapsam ve rapor sınırları [sözleşmelerde](docs/contracts.md), aşama ve doğrulama durumu [durum sayfasında](docs/status.md) açıklanır.
