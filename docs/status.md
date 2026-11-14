# Geliştirme durumu

Kod ve canlı Kali laboratuvar doğrulaması henüz yapılmadı. Aşağıdaki tüm aşamalar tamamlanmamıştır.

| Aşama | Kapsam | Durum | Kabul kapısı |
|---|---|---|---|
| P0 | Sözleşmeler ve laboratuvar | Devam ediyor | CLI/kapsam/veri sözleşmeleri, bağımsız test verisi ve araç uyumluluk manifesti tanımlı |
| P1 | İlk uçtan uca akış | Bekliyor | Nmap → ayrıştırıcı → SQLite → JSON; araç hatası ve iptal doğru kaydediliyor |
| P2 | Port keşfi ve kararlar | Bekliyor | Port keşfi, servis tanıma ve tekrar önleme kanıtlarla doğrulanıyor |
| P3 | Web keşfi | Bekliyor | HTTP/DNS sabitleme, Feroxbuster, soft-404 ve config izolasyonu laboratuvarda geçiyor |
| P4 | Otomatik kurulum | Bekliyor | Temiz Kali kurulum ve tekrar çalıştırma kabul testleri geçiyor |
| P5 | Pilot sürüm | Bekliyor | Hata matrisi, performans ölçümü, paketleme ve uçtan uca laboratuvar kabulü tamam |

Sürümler ve uyumluluk hedefleri [araç manifestinde](../config/tool-compatibility.toml) tutulur. `pending` test edilmediğini belirtir; planlanan sürüm güncel veya uyumlu olduğu anlamına gelmez.

## Geliştirme ortamı gözlemi

Kullanıcı onayıyla tam VM yerine WSL üzerinde geliştirme sürüyor. Mevcut ortam için bildirilen envanter: Rust kurulu; Nmap 7.991 (PLAN hedefi 7.99 ile uyuşmuyor); Feroxbuster 2.13.1; Bubblewrap 0.13.1; RustScan kurulu değil. Bunlar araçların birlikte çalıştığını veya Kali hedefini doğrulamaz; manifestteki hedef sürümleri değişmeden kalır. Tam VM ve ağ/laboratuvar testleri henüz çalıştırılmadı.

P0 test beklentileri [izole laboratuvar envanterinde](../lab/inventory.json) ve [pilot kabul senaryolarında](../tests/acceptance/pilot-cases.json) tanımlıdır. Bu JSON'lar uygulanmış ya da çalıştırılmış testler değil, planlanan beklentilerdir.
