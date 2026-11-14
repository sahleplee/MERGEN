# MERGEN P0 sözleşmeleri

`mergen scan 192.0.2.10 --profile standard --dry-run` kapsamı ve profil
sınırlarını JSON olarak gösterir. P0 ağ bağlantısı açmaz ve harici araç
başlatmaz. `doctor`, `setup`, gerçek `scan`, `scans list`,
`scans show <scan-id>` ve `report <scan-id> --format json --output report.json`
sözdizimini kabul eder. Uygulanmamış işlemler 2 koduyla döner. PLAN.md'deki
diğer çıkış kodları yürütme ve kayıt katmanlarına aittir.

`--scope` dosyasındaki `allow` ve `exclude` anahtarları IPv4, IPv4 CIDR,
hostname veya HTTP(S) URL dizileridir. Konumsal hedef `allow` dizisine
eklenir. Hariç tutulanlar önceliklidir. 256 sınırı hariç tutma ve tekrar
ayıklamadan sonraki benzersiz IPv4 adreslerine uygulanır. `/0` reddedilir.
Hostname ve URL
girdileri yalnız web kimliği oluşturur. URL başlangıç yolu korunur.
IPv6, URL kullanıcı bilgisi, sorgu, fragment ve percent-encoded yol
girdileri P0'da geçersizdir. Hariç tutulan URL aynı origin'deki kendisini
ve alt yollarını kapsar. İleride her URL ve çözülmüş IP ayrı ayrı
kapsam denetiminden geçmelidir. P0 yalnız kapsam girdisini doğrular.
İleride yürütücü, görev başlatmadan önce saklanan hariç tutma kurallarını
aday URL'ye ve göreve sabitlenen IP'ye uygulamalıdır.

`--ports` virgülle ayrılmış 1–65535 port numaralarını kabul eder.
`--wordlist` yerel bir dosyaya işaret eder. `--http-rate` 1–5 istek/s,
`--task-timeout` 1–1800 saniye aralığındadır. Görev süreleri profil üst
sınırlarıyla kısıtlanır. Önizleme bu ayarları gösterir.

Rapor modeli `schema_version: 1` kullanır. Görev, gözlem ve ham kanıt
kayıtları kimliklerle ilişkilendirilir. Servis yöntemi `table` veya
`probed` olarak kaydedilir. P0 kayıt üretmez. SQLite işlemleri, süreç
yaşam döngüsü ve araç adaptörleri bu teslimatın dışındadır.
