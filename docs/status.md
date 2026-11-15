# Geliştirme durumu

P1 WSL geliştirme kabulü geçti. Tam Kali VM pilot kabulü P5'te bekliyor; P5'teki tekrar üretilebilirlik, performans, kurulum, lisans ve platform kabul testleri tamamlandı iddiası yoktur. Geliştirme WSL'de, kullanıcı onayıyla yürütülüyor.

| Aşama | Durum | Kapsam |
|---|---|---|
| P0 — Sözleşmeler ve laboratuvar | Geliştirme kabulü tamamlandı | CLI/kapsam sözleşmeleri ve test verisi main'de. |
| P1 — Açık portlarda Nmap servis tespiti | WSL geliştirme kabulü geçti | Tek IPv4 hedefi, açık port listesi, Nmap → parser → private evidence/SQLite geçmiş/schema 1 JSON. |
| P2 — Port keşfi ve profiller | Bekliyor | RustScan keşfi; `quick`/`standard` full scan davranışı. |
| P3 — Web keşfi | Bekliyor | HTTP doğrulama, DNS sabitleme, Feroxbuster, soft-404 ve config izolasyonu. |
| P4 — Kurulum | Bekliyor | `doctor` ve onaylı `setup`. |
| P5 — Pilot | Bekliyor | Kali VM'de art arda üç tekrar, performans ölçümü, kurulum ve lisans kabulü, paket; Windows desteği kabul edilmedi. |

## Doğrulanan P1 sonucu

Birleşik main için Rust 1.100.0 `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` ve build geçti: 53 test geçti, 2 yardımcı test harness tarafından `ignored` işaretlendi. Yardımcılar parent test süreçlerinde ayrıca çalıştırıldı.

15 Kasım 2026'da WSL'de Python HTTP sunucusu `127.0.0.1:18080`'de, `18081` kapalıyken Nmap 7.991 ile tarandı. `--ports 18080,18081 --profile quick --task-timeout 20 --yes` ile bitiş kodu 0, iki gözlem (açık TCP portu ve `probed` HTTP servisi) üretildi. SQLite geçmişi, `scans show`, schema 1 JSON dışa aktarımı ve geri okuma doğrulandı; iki ham çıktı SHA-256 değeri bağımsız `sha256sum` ile eşleşti.

Bir saniyelik timeout denemesi `partial` tarama, `failed` görev, sıfır gözlem ve korunmuş iki hash'li kanıtla sonuçlandı; MERGEN çıkış kodu 3 doğrulandı. Daha fazla ölçüm ve kapsam [P1 kabul notlarında](p1.md) yer alır.

## Sınırlar

P1 yalnızca açıkça verilen TCP portlarda Nmap servis tespiti yapar. Port keşfi yoktur; `quick`/`standard` limitleri henüz full scan yürütmez. `doctor`, `setup`, RustScan ve web keşfi uygulanmamıştır. Nmap 7.991 geliştirme sürümü WSL kabulinde kullanıldı; PLAN hedefi 7.99 için uyumluluk henüz doğrulanmadı. WSL kabulü, Kali VM veya profesyonel dağıtım pilotu değildir.

Yerel veri dizini ve rapor kuralları [CLI sözleşmelerinde](contracts.md); süreç sınırları ve descendant garantisinin kapsamı [runner notlarında](runner.md) açıklanır.
