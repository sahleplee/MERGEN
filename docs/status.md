# Geliştirme durumu

P0 geliştirme kabulü tamamlandı. P1 Nmap tarama entegrasyonu ve entegrasyon testleri sürüyor; P1 kabulü henüz ilan edilmedi. Geliştirme, kullanıcı onayıyla WSL üzerinde yapılıyor. Tam VM pilot kabulü P5'te bekliyor.

| Aşama | Durum | Kapsam |
|---|---|---|
| P0 — Sözleşmeler ve laboratuvar | Geliştirme kabulü tamamlandı | CLI/kapsam sözleşmeleri ve planlanan test verisi main'de. |
| P1 — İlk uçtan uca tarama | Entegrasyon testleri sürüyor | Tek IPv4 hedefi, açık port listesi, Nmap → parser → yerel geçmiş/JSON. Son kabul sonucu bekleniyor. |
| P2 — Port keşfi ve profiller | Bekliyor | RustScan ile keşif ve `quick`/`standard` profillerinin canlı davranışı. |
| P3 — Servis ve web keşfi | Bekliyor | Tam Nmap servis akışı ve HTTP/dizin keşfi. |
| P4 — Kurulum | Bekliyor | `doctor` ve onaylı `setup`. |
| P5 — Pilot | Bekliyor | Hata/performance kabulü, paket ve gerçek Kali VM tekrarı. |

## Main'deki davranış

`scan --dry-run` kapsam/profil önizlemesi üretir, ağa bağlanmaz. History/report, özel yerel veri dizini, süreç yürütücüsü ve Nmap XML parser altyapısı main'de bulunur; canlı scan entegrasyonu henüz main'de yoktur. Bu nedenle main'den yeni tarama kaydı üretilmez. `doctor`, `setup`, RustScan ve web keşfi de henüz mevcut değildir. Rapor modeli `schema_version: 1` kullanır; [sözleşmelerde](contracts.md) veri ve CLI sınırları bulunur.

WSL'de gözlenen geliştirme araçları: Nmap 7.991, Feroxbuster 2.13.1, Bubblewrap 0.13.1; RustScan kurulu değil. Nmap 7.991, 7.99 PLAN hedefi için geliştirme fixture'ıdır; uyumluluk onayı değildir. PLAN hedefleri [araç manifestinde](../config/tool-compatibility.toml) korunur. WSL sonuçları gerçek Kali VM kabulü yerine geçmez.
