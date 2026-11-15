# MERGEN CLI sözleşmeleri

## Mevcut main davranışı

`mergen scan <hedef> --profile <quick|standard> --dry-run` kapsamı ve profil limitlerini JSON olarak gösterir; ağ isteği veya araç süreci başlatmaz. Main'de gerçek `scan`, `doctor` ve `setup` 2 koduyla kullanılamaz. `scans list`, `scans show <scan-id>` ve `report <scan-id> --format json` kayıtlı raporlar için çalışır. Canlı tarama entegrasyonu main'e alınana kadar CLI yeni scan kaydı oluşturmaz.

P1 entegrasyonunun kabul sınırı tek IPv4 hedefi ve açıkça belirtilen `--ports` listesidir. Etkileşimsiz canlı çalıştırma `--yes` gerektirir. Nmap argümanları kullanıcıdan serbest metin olarak alınmaz; adapter doğrulanmış alanlardan argümanları üretir. Bu canlı akış henüz main'de yoktur. `quick` ve `standard` profil limitleri önizlemede görünür; tam keşif bu profillerle P2/P3'te tamamlanacaktır. `quick` ilk 1.000 port planını, `standard` 1–65535 TCP port planını taşır; web dizin keşfi limiti sırasıyla yok ve en fazla iki alt seviyedir. Bu plan değerleri bugün canlı tam tarama davranışı değildir.

## Kapsam ve seçenekler

`--scope` TOML dosyasındaki `allow` ve `exclude` dizileri IPv4, IPv4 CIDR, hostname veya HTTP(S) URL kabul eder. Konumsal hedef `allow` listesine eklenir; hariç tutmalar önceliklidir. 256 hedef sınırı hariç tutma ve tekrar ayıklamadan sonraki benzersiz IPv4 adreslerine uygulanır; `/0` reddedilir. Hostname ve URL yalnız web kimliği verir, IP port taramasına izin sayılmaz. URL'nin başlangıç yolu korunur. IPv6, kullanıcı bilgisi, sorgu, fragment ve percent-encoded URL yolu reddedilir. URL hariç tutması aynı origin'deki eşleşen yolu ve alt yollarını kapsar.

Kapsam çözümlemesi tek başına ağ erişim izni uygulamaz. Her gerçek ağ/web görevi başlamadan önce hedef ve göreve sabitlenen IP saklanan izin ve hariç tutmalarla karşılaştırılmalıdır; yeni DNS cevabı veya yönlendirme kapsamı genişletmez.

`--ports` virgülle ayrılmış, sıfır olmayan 1–65535 portlarını alır; tekrarlar ayıklanır. P1 canlı tarama için bu listenin açıkça verilmesi gerekir. `--wordlist` yerel dosya yoludur. `--http-rate` 1–5 istek/s, `--task-timeout` 1–1800 saniye aralığındadır; bunların web/tarama etkisi ilgili akışlar uygulanana kadar yalnızca sözleşme/önizleme kapsamındadır. Kullanıcıdan serbest Nmap, RustScan veya başka araç argümanı alınmaz.

## Geçmiş, veri dizini ve rapor

`--data-dir` yerel geçmiş dizinini seçer. Aksi halde mutlak `XDG_DATA_HOME` ayarlıysa `<XDG_DATA_HOME>/mergen`, değilse mutlak `$HOME/.local/share/mergen` kullanılır. Göreli `XDG_DATA_HOME`/`HOME` reddedilir. Linux'ta MERGEN veri dizinini kullanıcıya özel `0700`, veritabanı ve kilit dosyalarını `0600` izinleriyle oluşturur. SQLite geçmişinde tarama snapshot'ları bulunur; geçmiş açılışında yarım kalan `running` kayıtları `interrupted` olarak kurtarılır.

`scans list` özetleri JSON olarak verir. `scans show <scan-id>` ve `report <scan-id> --format json` saklanan schema 1 raporunu stdout'a yazar. `report <scan-id> --output <dosya>` JSON dosyası üretir; var olan dosyanın üzerine yazmaz. `schema_version: 1` raporları scan, task, observation ve evidence kayıtlarını bağlar; servis yöntemi `table` (port tablosu eşlemesi) ile `probed` (aktif servis probu) ayrımını korur. Ham kanıt üretimi ve canlı tarama henüz main'de entegre değildir.

Geçersiz girdi veya bulunmayan scan ID 2; çalışma, geçmiş veya çıktı hatası 1 döndürür. `doctor` ve `setup` şu an 2 koduyla kullanılamaz. Uyumluluk hedefleri için [araç manifestine](../config/tool-compatibility.toml), aşama durumu için [durum sayfasına](status.md) bakın.
