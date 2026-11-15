# MERGEN

MERGEN, yetkili güvenlik değerlendirmeleri için Rust CLI'sidir. Hedef platform Kali Linux x86_64'tür. P1, WSL geliştirme kabulini geçti; P2/P3 kapsamı ve P5 pilot kabulü devam ediyor.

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

## P1 taraması

P1 yalnızca tek IPv4 hedefindeki açık TCP portlarda Nmap servis tespiti yapar. Port keşfi, serbest Nmap argümanları, web taraması veya dizin keşfi çalıştırmaz. Canlı tarama için `--ports` açıkça verilir; etkileşimsiz kullanım `--yes` gerektirir. Örnek kuru önizleme:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --ports 18080,18081 --profile quick --dry-run
```

Gerçek yerel HTTP kabul örneği için ilk terminalde sunucuyu başlatın:

```sh
python3 -m http.server 18080 --bind 127.0.0.1
```

İkinci terminalde:

```sh
cargo +1.100.0 run --locked -- scan 127.0.0.1 --ports 18080,18081 --profile quick --task-timeout 20 --yes
```

WSL kabul çalıştırmasında 18080 açık HTTP, 18081 kapalı bulundu; komut başarılı bitti ve rapora açık port ile probla belirlenen HTTP servisi yazıldı. Ölçülen kapsam ve sınırlar [P1 kabul notlarında](docs/p1.md) bulunur. `quick` ve `standard` profilleri P1'de full scan yapmaz; RustScan port keşfi P2, HTTP/DNS/dizin modülleri P3'tedir.

`doctor`, `setup`, RustScan keşfi ve web keşfi henüz uygulanmadı. Nmap 7.991 geliştirme sürümü WSL kabulinde kullanıldı; PLAN hedefi 7.99 henüz doğrulanmadı.

## Geçmiş ve raporlar

`mergen scans list`, `mergen scans show <scan-id>` ve `mergen report <scan-id> --format json` saklanan raporları gösterir. Dosyaya dışa aktarma için `--output report.json` kullanılır; mevcut dosyanın üzerine yazılmaz. `--data-dir` özel veri dizinini seçer. Varsayılan `XDG_DATA_HOME/mergen`, yoksa `$HOME/.local/share/mergen` olur. Raporlar `schema_version: 1` kullanır; kanıt yolları veri dizinine görelidir.

CLI ve kapsam kuralları [sözleşmelerde](docs/contracts.md), aşamalar [durum sayfasında](docs/status.md) açıklanır.
