# Geliştirme durumu

P1 ve P2 WSL geliştirme kabulü geçti. P2, gerçek RustScan → Nmap akışında standart dışı HTTP/SSH portlarını tanımladı ve timeout'ta keşif kanıtını korudu. Tam Kali VM pilot kabulü P5'tedir. Geliştirme WSL'de, kullanıcı onayıyla yürütülüyor.

P3 HTTP doğrulamayı standard profilde izole Feroxbuster, soft-404 sınıflandırma ve en çok iki alt seviye dizin keşfine bağlar. P4 ise salt okunur `mergen doctor` ve manifest tabanlı, tek onaylı, idempotent `mergen setup` komutlarını ekler. Son kodda 130 test, biçim kontrolü ve uyarısız Clippy geçti. Gerçek WSL denemelerinde `doctor`, `setup --dry-run` ve `setup --yes` (değişiklik gerekmezken no-op) çıkış 0 verdi ve olmayan veri dizinini oluşturmadı. Ayrıntılar [P4 notlarında](p4.md) ve [P3 notlarında](p3.md) tutulur.

| Aşama | Durum | Kapsam |
|---|---|---|
| P0 — Sözleşmeler ve laboratuvar | Geliştirme kabulü tamamlandı | CLI/kapsam sözleşmeleri ve test verisi main'de. |
| P1 — Açık portlarda Nmap servis tespiti | WSL geliştirme kabulü geçti | Tek IPv4 hedefi, açık port listesi, Nmap → parser → private evidence/SQLite geçmiş/schema 1 JSON. |
| P2 — Port keşfi ve profiller | WSL geliştirme kabulü geçti | Gerçek RustScan → Nmap loopback, profil portları, bağımlılıklar, tekrar önleme, çoklu IPv4 hata testleri ve ortak Nmap hedef süresi. Tarihsel P2 teslimatı web aşaması içermez. |
| P3 — Web keşfi | WSL geliştirme kabulü geçti | Probed HTTP(S)/açık web hedefleri, DNS pin, TLS, izole Ferox, soft-404, kontrollü iki seviye keşif ve ortak origin bütçesi. |
| P4 — Kurulum | WSL geliştirme kabulü geçti | Salt okunur `doctor` (araç/hash/Bubblewrap smoke/wordlist/CA/izin), manifest tabanlı idempotent `setup [--dry-run] [--yes]`. |
| P5 — Pilot | Bekliyor | Kali VM'de art arda üç tekrar, performans ölçümü, kurulum ve lisans kabulü, paket; Windows desteği kabul edilmedi. |

## Doğrulanan P1 sonucu

Birleşik main için Rust 1.100.0 `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` ve build geçti: 53 test geçti, 2 yardımcı test harness tarafından `ignored` işaretlendi. Yardımcılar parent test süreçlerinde ayrıca çalıştırıldı.

15 Kasım 2026'da WSL'de Python HTTP sunucusu `127.0.0.1:18080`'de, `18081` kapalıyken Nmap 7.991 ile tarandı. `--ports 18080,18081 --profile quick --task-timeout 20 --yes` ile bitiş kodu 0, iki gözlem (açık TCP portu ve `probed` HTTP servisi) üretildi. SQLite geçmişi, `scans show`, schema 1 JSON dışa aktarımı ve geri okuma doğrulandı; iki ham çıktı SHA-256 değeri bağımsız `sha256sum` ile eşleşti.

Bir saniyelik timeout denemesi `partial` tarama, `failed` görev, sıfır gözlem ve korunmuş iki hash'li kanıtla sonuçlandı; MERGEN çıkış kodu 3 doğrulandı. Daha fazla ölçüm ve kapsam [P1 kabul notlarında](p1.md) yer alır.

## Sınırlar

P2'nin tarihsel kabulü [P2 notlarında](p2.md) açıklanır; `--ports` RustScan keşif kümesidir. P3'te yalnız Nmap'in aktif probla doğruladığı HTTP(S) servisi web görevi üretir; port tablosu tahmini üretmez. `doctor` ve `setup` WSL'de doğrulandı ([P4 notları](p4.md)); temiz Kali VM'de sıfırdan kurulum kabulü P5'tedir.

P2'nin birleşik kodu üzerinde 83 test geçti; iki child-process helper harness tarafından `ignored` işaretlenir ve parent testler tarafından ayrıca çalıştırılır. Biçim kontrolü, tüm hedeflerde uyarısız Clippy ve build geçti. Bağımsız kabul; hedef hatası, iptal, hash'li kanıt kurtarma, seyrek Nmap gruplarında ortak hedef süresi ve doğrulanmamış `2.3.0` binary reddini kapsar.

İlk RustScan kurulumu ağ filtresinde durdu; kullanıcı daha sonra Kali paketini kurdu. Paket sürümü `2.4.1-0kali1`, aracın bildirdiği `2.3.0` sürümü upstream sürüm `2.4.1` kaynaklarındaki Cargo sürümünden gelir. Yalnız bu bildirim ve ölçülmüş Kali executable hash'i birlikte desteklenir; bu, build uyumluluk kimliğidir ve güvenlik imzası değildir. Gerçek araç loopback fixture'ları kaynak biçiminden türetilen fixture'lardan ayrıdır. 18 Kasım 2026'da gerçek RustScan → Nmap taraması 6,294 saniyede `completed` / 0, bir saniyelik sınır denemesi 1,129 saniyede `partial` / 3 verdi. SQLite, geçmiş, JSON ve ham kanıt hash'leri eşleşti; geçici dinleyiciler kapatıldı. Nmap 7.991 geliştirme sürümüdür; PLAN hedefi 7.99 için uyumluluk henüz doğrulanmadı. WSL geliştirme kontrolleri Kali VM veya profesyonel dağıtım pilotu değildir.

Yerel veri dizini ve rapor kuralları [CLI sözleşmelerinde](contracts.md); süreç sınırları ve descendant garantisinin kapsamı [runner notlarında](runner.md) açıklanır.
