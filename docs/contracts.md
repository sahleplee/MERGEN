# MERGEN CLI sözleşmeleri

## Mevcut CLI

`mergen scan <hedef> --profile <quick|standard> --dry-run` kapsam ve limitleri JSON olarak gösterir; bağlantı veya araç süreci başlatmaz. Uygun tek IPv4 ve kullanıcının belirttiği TCP port listesi verildiğinde önizleme P1'de kullanılabilir Nmap servis tespiti aşamasını ve argv'yi gösterir.

Canlı P1 taraması tam olarak bir IPv4 hedefi ve boş olmayan, sıfır içermeyen `--ports` listesi ister. Web hedefi ve birden fazla IPv4 canlı P1 için reddedilir. Yalnızca belirtilen TCP portlarında Nmap servis tespiti yapılır; port keşfi yoktur. Araç argümanları MERGEN tarafından oluşturulur; serbest Nmap/RustScan argümanları kabul edilmez. CLI Nmap yolunu ve argv'yi gösterir. TTY'de `--yes` yoksa onay ister; etkileşimsiz tarama `--yes` gerektirir. Nmap varlığı ve sürümü onaydan sonra denetlenir; izinli geliştirme sürümü değilse hedef taraması başlamaz.

Nmap'in `-sT -Pn -n -sV --version-light` seçenekleri yalnızca kullanıcının belirttiği TCP port listesinde servis tespiti için kullanılır. Nmap 7.991 WSL geliştirme kabulinde kullanılmıştır; PLAN hedefi 7.99'un uyumluluğu doğrulanmamıştır. Adapter ayrıntısı [P1 notlarında](p1.md), XML parser sınırları [parser belgesinde](nmap-parser.md) bulunur.

`quick` ve `standard` varsayılan limit kümeleri taşır; P1'de bunlar tam tarama değildir. `quick` ilk 1.000 portu, `standard` 1–65535 TCP portunu planlar; dizin derinliği sırasıyla yok ve en çok iki alt seviyedir. RustScan ile port keşfi P2, HTTP doğrulama, DNS sabitleme, Feroxbuster, soft-404 ve config izolasyonu P3'tür. `--wordlist` yerel bir dosya gerektirir; `--http-rate` 1–5 istek/s aralığındadır. `--task-timeout` P1'de desteklenir; 1–1800 saniye aralığındadır ve süre profil limitini aşamaz. Canlı P1 taraması `--wordlist`, `--http-rate` ve `--insecure-tls` seçeneklerini reddeder. `doctor`, `setup`, RustScan ve web taraması henüz uygulanmamıştır.

Başarılı tarama 0, tarama başarısızlığı 1, geçersiz girdi/önkoşul 2, timeout/çıktı sınırında kısmi tarama 3, SIGINT iptali 130 döndürür.

## Kapsam

`--scope` TOML dosyasındaki `allow` ve `exclude` dizileri IPv4, IPv4 CIDR, hostname veya HTTP(S) URL kabul eder. Konumsal hedef `allow` listesine eklenir; hariç tutmalar önceliklidir. 256 hedef sınırı hariç tutma ve tekrar ayıklamadan sonraki benzersiz IPv4 adreslerine uygulanır; `/0` reddedilir. Hostname ve URL yalnız web kimliği verir, IP port taramasına izin sayılmaz. URL'nin başlangıç yolu korunur. IPv6, kullanıcı bilgisi, sorgu, fragment ve percent-encoded URL yolu reddedilir. URL hariç tutması aynı origin'deki eşleşen yolu ve alt yollarını kapsar.

Her gerçek görev başlamadan önce hedef ve göreve sabitlenen IP saklanan izin ve hariç tutmalarla karşılaştırılmalıdır; yeni DNS cevabı, yönlendirme veya hostname gözlemi kapsamı genişletmez.

`--ports` virgülle ayrılmış 1–65535 portlarını alır; sıfır reddedilir ve tekrarlar ayıklanır. `--wordlist` yerel dosya yoludur. Web ayarları ilgili P3 akışı tamamlanana kadar web görevi başlatmaz.

## Yerel geçmiş, kanıt ve rapor

`--data-dir` yerel veri dizinini seçer. Aksi halde mutlak `XDG_DATA_HOME` ayarlıysa `<XDG_DATA_HOME>/mergen`, değilse mutlak `$HOME/.local/share/mergen` kullanılır. Göreli ortam yolları reddedilir. Unix'te veri/scan dizinleri `0700`, veritabanı ve kanıt dosyaları `0600` izinleriyle oluşturulur. SQLite geçmişi `scan-<id>` dizinlerini işaret eden schema 1 rapor snapshot'larını tutar.

Kanıt yolları `scan-<id>/nmap.stdout` ve `scan-<id>/nmap.stderr` gibi veri dizinine göreli kaydedilir. Nmap stdout/stderr toplam ham çıktı limiti 8 MiB; rapor snapshot sınırı kurtarma başlığı dahil 16 MiB'dir. Başarılı çıktı SHA-256 taşır. Yarım kalan kayıtta hash `null` ise başlangıç kurtarması her beklenen özel, normal dosyada en çok 8 MiB okuyarak hash hesaplar; doğrulanamayan hash `null` kalır. Ayrıntı [P1 notlarında](p1.md).

`scans list` özetleri JSON verir. `scans show <scan-id>` ve `report <scan-id> --format json` saklanan raporu stdout'a yazar. `report <scan-id> --output <dosya>` var olan dosyanın üzerine yazmaz. `schema_version: 1` scan, task, observation ve evidence kayıtlarını bağlar; `table` port tablosu eşlemesini, `probed` aktif servis probunu gösterir.

Geçersiz girdi veya bulunmayan scan ID 2; çalışma, geçmiş veya çıktı hatası 1 döndürür. Yarım kayıtlar `interrupted` olarak kurtarılır. Süreç yaşam döngüsü ve direct-child/grandchild garantisi [runner notlarında](runner.md) açıklanır.
