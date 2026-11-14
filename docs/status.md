# Geliştirme durumu

P0 sözleşmeleri ve planlanan test verisi main'e birleşti; P0 geliştirme kabulü tamamlandı. Birleşik revizyonda 12 test WSL'de geçmiş durumda, orkestratör main üzerindeki birleşmiş sonucu yeniden kontrol ediyor. Gerçek Kali VM kabulü P5 kapısıdır ve henüz yapılmadı.

| Aşama | Durum | Açıklama |
|---|---|---|
| P0 — Sözleşmeler ve laboratuvar | Geliştirme kabulü tamamlandı | Kapsam/profil sözleşmeleri, bağımsız kabul verisi ve laboratuvar envanteri birleşti; gerçek Kali VM doğrulaması P5'te. |
| P1 — İlk altyapı | Başlıyor | Nmap → parser → SQLite → JSON akışına hazırlık; gerçek tarama henüz yok. |
| P2 — Port keşfi ve kararlar | Bekliyor | RustScan, profiller, görev bağımlılıkları ve tekrar önleme. |
| P3 — Web keşfi | Bekliyor | HTTP/DNS sabitleme, Feroxbuster, soft-404 ve config izolasyonu. |
| P4 — Otomatik kurulum | Bekliyor | `doctor`, onaylı `setup` ve wordlist yönetimi. |
| P5 — Pilot sürüm | Bekliyor | Hata/performance kabulü, özel paket ve gerçek Kali VM dahil uçtan uca laboratuvar tekrarı. |

## Mevcut CLI sınırı

P0'da `scan --dry-run` kapsamı, profil sınırlarını ve planlanan aşamaları JSON olarak gösterir; ağ bağlantısı veya harici araç başlatmaz. Tam tarama, `doctor`, `setup`, `scans list/show` geçmişi ve `report` üretimi henüz kullanılamaz. P0 komut sözleşmesi ve kapsam kuralları [burada](contracts.md), gelecekteki kabul verileri [burada](../tests/acceptance/pilot-cases.json) ve [laboratuvar envanterinde](../lab/inventory.json) bulunur.

## WSL araç gözlemi

Orkestratörün WSL komutlarıyla gözlemlediği araç durumu: Rust kurulu; Nmap 7.991; Feroxbuster 2.13.1; Bubblewrap 0.13.1; RustScan kurulu değil. Nmap gözlemi PLAN hedefi 7.99 ile uyuşmaz; bu fark uyumluluk onayı veya test sonucu değildir. Uyumluluk manifestindeki hedefler değiştirilmemiştir. WSL sonuçları Kali x86_64 veya gerçek VM kabulü yerine geçmez.

Geliştirme ve CI, Rust 1.100.0 ile `cargo fmt --all -- --check`, `cargo check --locked`, `cargo clippy --locked --all-targets -- -D warnings` ve `cargo test --locked` komutlarını kullanır. Geçici `/tmp/mergen-dev` cache'i isteğe bağlıdır; WSL restart sonrası silinmiş ya da korunmuş olacağı varsayılmaz.
