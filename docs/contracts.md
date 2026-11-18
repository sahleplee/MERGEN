# MERGEN CLI sözleşmeleri

## Mevcut CLI

`mergen scan <hedef> --profile <quick|standard> --dry-run` kapsamı, etkin portları, limitleri ve koşullu RustScan → Nmap görev planını JSON olarak gösterir; bağlantı veya araç süreci başlatmaz. Web/hostname kapsamını içeren önizleme canlı ağ akışının kullanılamadığını ve P3 gereksinimini gösterir.

Canlı P2 taraması IPv4/CIDR kapsamındaki en çok 256 benzersiz hedefi sırayla işler. Web hedefi, hostname veya karışık web/ağ kapsamı reddedilir. Önce RustScan port keşfi, ardından yalnız bulunan portlarda Nmap servis tespiti yapılır. Geçerli sıfır-port keşfi Nmap görevi oluşturmaz. Araç argümanları MERGEN tarafından oluşturulur; serbest Nmap/RustScan argümanları kabul edilmez. TTY'de `--yes` yoksa tek onay ister; etkileşimsiz tarama `--yes` gerektirir. Araç varlığı ve sürümleri onaydan sonra denetlenir; izinli geliştirme sürümü değilse hedef taraması başlamaz.

Nmap'in `-sT -Pn -n -sV --version-light` seçenekleri yalnız RustScan'in bulduğu TCP portlarında servis tespiti için kullanılır. `-sV` aktif prob gönderir; yalnız port numarası doğrulanmış servis kimliği sayılmaz. Nmap 7.991 önceki P1 WSL kabulünde kullanılmıştır; PLAN hedefi 7.99'un uyumluluğu doğrulanmamıştır. P2 davranışı ve gerçek RustScan kabulünün durumu [P2 notlarında](p2.md), XML parser sınırları [parser belgesinde](nmap-parser.md) bulunur.

`quick`, sürümlenmiş ilk 1.000 portu; `standard`, 1–65535 TCP portunu keşfeder. `--ports` bu keşif kümesini değiştirir; P1'deki doğrudan Nmap anlamını taşımaz. P2 yalnız profillerin ağ aşamalarını yürütür. Aynı anda bir ağ görevi çalışır; RustScan bağlantı eşzamanlılığı 64'tür. Port keşfi hedef başına 1800, Nmap hedef başına toplam 600 saniye ile sınırlıdır; Nmap grupları aynı son zamanı paylaşır. Süre bitince başlamayan gruplar gerekçesiyle `skipped`, tarama `partial` / 3 olur; sonraki hedef sürer. `--task-timeout` 1–1800 saniye aralığındadır ve bu bütçeleri yalnız azaltır. HTTP doğrulama, DNS sabitleme, Feroxbuster, soft-404 ve config izolasyonu P3'tür. `--wordlist` yerel bir dosya gerektirir; `--http-rate` 1–5 istek/s aralığındadır. Canlı P2 taraması `--wordlist`, `--http-rate` ve `--insecure-tls` seçeneklerini reddeder. `doctor`, `setup` ve web taraması henüz uygulanmamıştır.

Başarılı tarama 0, tamamen başarısız çalışma 1, geçersiz girdi/önkoşul 2, karışık başarı veya timeout/çıktı sınırında kısmi tarama 3, SIGINT iptali 130 döndürür. Hatalı görev yalnız bağımlı işleri engeller; bağımsız IP'ler sürer. Depolama hatası yeni işleri durdurur ve önceki sonuçları korur.

## Kapsam

`--scope` TOML dosyasındaki `allow` ve `exclude` dizileri IPv4, IPv4 CIDR, hostname veya HTTP(S) URL kabul eder. Konumsal hedef `allow` listesine eklenir; hariç tutmalar önceliklidir. 256 hedef sınırı hariç tutma ve tekrar ayıklamadan sonraki benzersiz IPv4 adreslerine uygulanır; `/0` reddedilir. Hostname ve URL yalnız web kimliği verir, IP port taramasına izin sayılmaz. URL'nin başlangıç yolu korunur. IPv6, kullanıcı bilgisi, sorgu, fragment ve percent-encoded URL yolu reddedilir. URL hariç tutması aynı origin'deki eşleşen yolu ve alt yollarını kapsar.

Her gerçek görev başlamadan önce hedef ve göreve sabitlenen IP saklanan izin ve hariç tutmalarla karşılaştırılmalıdır; yeni DNS cevabı, yönlendirme veya hostname gözlemi kapsamı genişletmez.

`--ports` virgülle ayrılmış 1–65535 portlarını alır; sıfır reddedilir ve tekrarlar ayıklanır. `--wordlist` yerel dosya yoludur. Web ayarları ilgili P3 akışı tamamlanana kadar web görevi başlatmaz.

## Yerel geçmiş, kanıt ve rapor

`--data-dir` yerel veri dizinini seçer. Aksi halde mutlak `XDG_DATA_HOME` ayarlıysa `<XDG_DATA_HOME>/mergen`, değilse mutlak `$HOME/.local/share/mergen` kullanılır. Göreli ortam yolları reddedilir. Unix'te veri/scan dizinleri `0700`, veritabanı ve kanıt dosyaları `0600` izinleriyle oluşturulur. SQLite geçmişi `scan-<id>` dizinlerini işaret eden schema 1 rapor snapshot'larını tutar.

Kanıt yolları `scan-<id>/<IPv4>-rustscan.stdout|stderr` ve `scan-<id>/<IPv4>-nmap.stdout|stderr` gibi veri dizinine göreli kaydedilir; büyük Nmap port grupları `nmap-<grup>` eki kullanır. Eski P1 `nmap.stdout|stderr` kurtarması korunur. Her araç sürecinin stdout/stderr toplam ham çıktı limiti 8 MiB; rapor snapshot sınırı kurtarma başlığı dahil 16 MiB'dir. Tamamlanmış çıktı SHA-256 taşır. Yarım kalan kayıtta hash `null` ise başlangıç kurtarması her beklenen özel, normal dosyada en çok 8 MiB okuyarak hash hesaplar; doğrulanamayan hash `null` kalır. Ayrıntı [P2 notlarında](p2.md).

`scans list` özetleri JSON verir. `scans show <scan-id>` ve `report <scan-id> --format json` saklanan raporu stdout'a yazar. `report <scan-id> --output <dosya>` var olan dosyanın üzerine yazmaz. `schema_version: 1` scan, task, observation ve evidence kayıtlarını bağlar; `table` port tablosu eşlemesini, `probed` aktif servis probunu gösterir. Nmap görevi kaynak keşif task'ını, gerekçesini ve RustScan stdout kanıtını işaret eder. Sonraki görevlerin hatası önceki keşif gözlemlerini silmez.

Geçersiz girdi veya bulunmayan scan ID 2; çalışma, geçmiş veya çıktı hatası 1 döndürür. Yarım kayıtlar `interrupted` olarak kurtarılır. Süreç yaşam döngüsü ve direct-child/grandchild garantisi [runner notlarında](runner.md) açıklanır.
