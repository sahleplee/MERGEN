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
