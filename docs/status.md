# Geliştirme durumu

P1 ve P2 WSL geliştirme kabulü geçti. P2, gerçek RustScan → Nmap akışında standart dışı HTTP/SSH portlarını tanımladı ve timeout'ta keşif kanıtını korudu. Tam Kali VM pilot kabulü P5'tedir. Geliştirme WSL'de, kullanıcı onayıyla yürütülüyor.

P0–P5 aşamalarının tamamı WSL2 `kali-linux` geliştirme ortamında doğrulandı. Terminal çıktıları varsayılan olarak okunabilir ve TTY-duyarlı renkli **Türkçe**dir (`--lang en` / `MERGEN_LANG=en` ile İngilizce, global `--json` ile makinece okunabilir JSON, `NO_COLOR=1` ile renksiz). `ratatui` + `crossterm` tabanlı 5 sekmeli etkileşimli TUI (`1: Yeni Tarama`, `2: Canlı Akış`, `3: Geçmiş`, `4: Sistem`, `5: CVE`), parametresiz `mergen` çağrısında doğrudan `1: Yeni Tarama` sekmesinde açılır. Çevrimdışı CVE aday eşleştirmesi (37 gömülü kayıt) ve isteğe bağlı yerel SQLite veritabanı (`cve.sqlite3` v2: NVD JSON 2.0 + CISA KEV + EPSS + Debian Security Tracker backport doğrulaması, `mergen cve status|lookup|import|update|purge`), HTML/Markdown rapor dışa aktarımı (`--format html|md`), tarama fark analizi (`mergen scans diff`), kayıtlı şablonlar (`mergen presets` / `--preset`), çok hedefli tarama sürdürme (`--resume`), pasif HTTP güvenlik başlığı/teknoloji/çerez denetimi ve isteğe bağlı pasif Nmap betikleri (`--passive-scripts`) eklendi. P5 kapsamında `v0.1.0-pilot` release paketi (`dist/mergen-0.1.0-pilot-linux-x86_64.tar.gz`, **4.011.293 bayt**, SHA-256: `5f763e181390f1344db80274617552ec0df863800430ddaede71ef77e7ab800a`), otomasyon testleri (**162 geçti, 0 başarısız, 4 ignored** + 2 gerçek Bubblewrap izolasyon testi), canlı NVD/EPSS/Debian smoke testleri ve 3 tekrarlı gerçek loopback pilot koşusu geçti. Ayrıntılar [P5 notlarında](p5.md), [P4 notlarında](p4.md) ve [P3 notlarında](p3.md) tutulur.

| Aşama | Durum | Kapsam |
|---|---|---|
| P0 — Sözleşmeler ve laboratuvar | Geliştirme kabulü tamamlandı | CLI/kapsam sözleşmeleri ve test verisi main'de. |
| P1 — Açık portlarda Nmap servis tespiti | WSL geliştirme kabulü geçti | Tek IPv4 hedefi, açık port listesi, Nmap → parser → private evidence/SQLite geçmiş/schema 1 JSON. |
| P2 — Port keşfi ve profiller | WSL geliştirme kabulü geçti | Gerçek RustScan → Nmap loopback, profil portları, bağımlılıklar, tekrar önleme, çoklu IPv4 hata testleri ve ortak Nmap hedef süresi. Tarihsel P2 teslimatı web aşaması içermez. |
| P3 — Web keşfi | WSL geliştirme kabulü geçti | Probed HTTP(S)/açık web hedefleri, DNS pin, TLS, izole Ferox, soft-404, kontrollü iki seviye keşif ve ortak origin bütçesi. |
| P4 — Kurulum | WSL geliştirme kabulü geçti | Salt okunur `doctor` (araç/hash/Bubblewrap smoke/wordlist/CA/izin), manifest tabanlı idempotent `setup [--dry-run] [--yes]`. |
| P5 — Pilot | WSL pilot kabulü geçti | 3x tekrarlı loopback pilot koşusu, bellek/süre/istek ölçümleri, release tar paketi, kullanım/lisans/örnek rapor. Temiz Kali VM sıfırdan kurulum, Nmap 7.99 ve NPSL hukuki incelemesi bekliyor. |

## Doğrulanan P1 sonucu

Birleşik main için Rust 1.100.0 `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` ve build geçti: 53 test geçti, 2 yardımcı test harness tarafından `ignored` işaretlendi. Yardımcılar parent test süreçlerinde ayrıca çalıştırıldı.

15 Kasım 2026'da WSL'de Python HTTP sunucusu `127.0.0.1:18080`'de, `18081` kapalıyken Nmap 7.991 ile tarandı. `--ports 18080,18081 --profile quick --task-timeout 20 --yes` ile bitiş kodu 0, iki gözlem (açık TCP portu ve `probed` HTTP servisi) üretildi. SQLite geçmişi, `scans show`, schema 1 JSON dışa aktarımı ve geri okuma doğrulandı; iki ham çıktı SHA-256 değeri bağımsız `sha256sum` ile eşleşti.

Bir saniyelik timeout denemesi `partial` tarama, `failed` görev, sıfır gözlem ve korunmuş iki hash'li kanıtla sonuçlandı; MERGEN çıkış kodu 3 doğrulandı. Daha fazla ölçüm ve kapsam [P1 kabul notlarında](p1.md) yer alır.

## Sınırlar

P2'nin tarihsel kabulü [P2 notlarında](p2.md) açıklanır; `--ports` RustScan keşif kümesidir. P3'te yalnız Nmap'in aktif probla doğruladığı HTTP(S) servisi web görevi üretir; port tablosu tahmini üretmez. `doctor` ve `setup` WSL'de doğrulandı ([P4 notları](p4.md)); temiz Kali VM'de sıfırdan kurulum kabulü P5'tedir.

P2'nin birleşik kodu üzerinde 83 test geçti; iki child-process helper harness tarafından `ignored` işaretlenir ve parent testler tarafından ayrıca çalıştırılır. Biçim kontrolü, tüm hedeflerde uyarısız Clippy ve build geçti. Bağımsız kabul; hedef hatası, iptal, hash'li kanıt kurtarma, seyrek Nmap gruplarında ortak hedef süresi ve doğrulanmamış `2.3.0` binary reddini kapsar.

İlk RustScan kurulumu ağ filtresinde durdu; kullanıcı daha sonra Kali paketini kurdu. Paket sürümü `2.4.1-0kali1`, aracın bildirdiği `2.3.0` sürümü upstream sürüm `2.4.1` kaynaklarındaki Cargo sürümünden gelir. Yalnız bu bildirim ve ölçülmüş Kali executable hash'i birlikte desteklenir; bu, build uyumluluk kimliğidir ve güvenlik imzası değildir. Gerçek araç loopback fixture'ları kaynak biçiminden türetilen fixture'lardan ayrıdır. 18 Kasım 2026'da gerçek RustScan → Nmap taraması 6,294 saniyede `completed` / 0, bir saniyelik sınır denemesi 1,129 saniyede `partial` / 3 verdi. SQLite, geçmiş, JSON ve ham kanıt hash'leri eşleşti; geçici dinleyiciler kapatıldı. Nmap 7.991 geliştirme sürümüdür; PLAN hedefi 7.99 için uyumluluk henüz doğrulanmadı. WSL geliştirme kontrolleri Kali VM veya profesyonel dağıtım pilotu değildir.

Yerel veri dizini ve rapor kuralları [CLI sözleşmelerinde](contracts.md); süreç sınırları ve descendant garantisinin kapsamı [runner notlarında](runner.md) açıklanır.
