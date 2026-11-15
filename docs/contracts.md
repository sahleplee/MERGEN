# MERGEN CLI sözleşmeleri

`mergen scan 192.0.2.10 --profile standard --dry-run` kapsamı ve profil
sınırlarını JSON olarak gösterir. P0 ağ bağlantısı açmaz ve harici araç
başlatmaz. `doctor`, `setup` ve gerçek `scan` bu aşamada
2 koduyla döner. PLAN.md'deki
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

## Yerel tarama geçmişi

`scans list` tarama özetlerini, `scans show <scan-id>` ve
`report <scan-id> --format json` tam raporu JSON olarak yazdırır.
`report <scan-id> --output <dosya>` çıktıyı dosyaya kaydeder ve mevcut dosyayı korur.
`--data-dir` ile veri dizini seçilebilir. Varsayılan konum mutlak
`XDG_DATA_HOME` altında `mergen`, değişken boş veya tanımsızsa
`HOME/.local/share/mergen` dizinidir. Göreli ortam yolları hata verir.
Geçmiş açıldığında yarım kalan kayıtlar `interrupted` olarak güncellenir.
Geçersiz veya bulunamayan kimlik 2, kayıt ve çıktı hataları 1 döndürür.

Rapor modeli `schema_version: 1` kullanır. Görev, gözlem ve ham kanıt
kayıtları kimliklerle ilişkilendirilir. Servis yöntemi `table` veya
`probed` olarak kaydedilir. Tarama önizlemesi kayıt oluşturmaz.
