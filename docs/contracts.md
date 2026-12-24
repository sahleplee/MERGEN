# MERGEN CLI sözleşmeleri

## Kapsam, onay ve profiller

`scan <hedef>` ve `--scope` TOML içindeki `allow`/`exclude` listeleri IPv4, CIDR, hostname ve HTTP(S) URL kabul eder. Konumsal hedef allow'a eklenir; exclude üstündür. Ağ sınırı ayıklamadan sonra en çok 256 benzersiz IPv4'tür; /0 ve IPv6 reddedilir. Hostname/URL web kimliğidir, çözümlenen IP'nin portlarını tarama izni değildir.

`--dry-run` kapsamı, limitleri, mevcut/koşullu modülleri ve ek Ferox başlangıç isteklerini gösterir; DNS, bağlantı, araç süreci veya geçmiş oluşturmaz. Canlı çalışmada tek onay gerekir; etkileşimsiz kullanım `--yes` ister. Araç sürümleri ve gerçek izolasyon önkoşulları onaydan sonra sınanır. Serbest tool argümanı kabul edilmez.

`quick` ağda sabit RustScan ilk 1.000 portunu, `standard` 1–65535'i keşfeder; `--ports` bu kümeyi değiştirir ve açık ağ hedefi gerektirir. RustScan'in bulduğu portlarda Nmap `-sT -Pn -n -sV --version-light` çalışır. Yalnız `probed` HTTP(S) kimliği web görevi üretir; tablo tahmini üretmez. Açık web hedefleri ayrıca işlenir. `quick` HTTP doğrular; `standard` izole Feroxbuster ve MERGEN kontrollü, başlangıç yoluna göre en çok iki alt seviyeli dizin keşfi de yapar. Aynı URL/IP görevi çoğaltılmaz.

URL başlangıç yolu korunur; query, fragment, userinfo ve percent-encoded path reddedilir. Kullanıcının izniyle `/app/` aynı origin'in yalnız `/app` karşılığını da yetkilendirir; bu aynı kaynak garantisi değildir. Kök, kardeş veya farklı origin'e genişleme ve exclude aşımı yoktur. Redirect/link/sertifika adı yeni yetki üretmez; redirect kaydedilir, izlenmez.

## Web ayarları ve sınırlar

`--wordlist` yalnız standard için yerel, en çok 1 MiB dosyadır. Onaydan sonra ilk GET öncesi içerik bir kez alınır; unsafe entry reddedilir. Her görev kapsam/exclude/derinlik süzer ve hash'li özel kopya üretir; Ferox ayrı salt okunur snapshot kullanır. Değişen orijinal dosya yürüyen keşfi değiştirmez. Varsayılan on girdilik listenin [sabit kaynak/hash/lisans kaydı](../config/web-small.provenance.md) vardır.

`--http-rate` 1–5, varsayılan 5'tir. Her Ferox görevi normal başlangıç GET'ine ek kullanıcı onaylı iki kontrol GET'i yapabilir; önizleme ve görev raporu bunu açıklar. Sonraki kelime taraması seçilen tool hızındadır. Native önkontrol/referans/aday istekleri ortak pace kullanır; Ferox öncesi/sonrası bir saniyelik bariyer vardır. Token bucket burst'leri nedeniyle minimum 200 ms veya bütün istekler için katı kayan-pencere garantisi yoktur.

Aynı anda bir ağ görevi çalışır; RustScan bağlantı eşzamanlılığı 64, Ferox thread sayısı 1'dir. RustScan hedef başına 1800, Nmap hedef başına toplam 600 saniye sınırındadır. Nmap batch'leri tek son zamanı paylaşır. Web evreleri origin başına toplam 1800 saniyeyi paylaşır; yeni alt görev süreyi sıfırlamaz. `--task-timeout` 1–1800 aralığında bu bütçeleri azaltır; native HTTP isteği ayrıca en çok 30 saniyedir.

Hostname IPv4'e hazırlanır ve kaydedilir; curl pin'i ve Ferox'un hosts-only görünümü aynı IP'yi kullanır, Host/TLS SNI korunur. Varsayılan TLS güveni sistem CA dosya/dizinleridir. `--insecure-tls` tüm web evrelerinde aynı uygulanır ve raporlanır. Kullanıcı config/proxy/ortam CA ayarları etkisizleştirilir. Bubblewrap önkoşulu başarısızsa dizin görevi gerekçeli kısmi bırakılır; diğer doğrulanmış sonuçlar korunur.

Üç tam, sabit referansın status/gövde hash eşleşmesi `matched`, farklı yanıt `distinct`, belirsiz/eksik/dinamik yanıt `unknown` olur. Ham aday ve gruplanmış sonuç silinmez; HTTP 200 tek başına zafiyet değildir. Ferox exit 0'a ek config, iki akış, tamamlanma/hata sayaçları ve onaylı snapshot kelime sayısı doğrulanır.

## Yerel geçmiş ve sonuç

`--data-dir` yerel dizini seçer; aksi halde mutlak XDG_DATA_HOME/mergen, yoksa mutlak HOME/.local/share/mergen kullanılır. Göreli ortam yolları reddedilir. Unix veri/scan dizinleri 0700, DB/kanıtlar özel dosya izinleriyle oluşturulur. Schema 1 rapor scan/task/observation/evidence ilişkilerini, sürüm/argümanları, wordlist hash'lerini ve sınıflandırma kaynaklarını saklar.

Kanıt yolları veri dizinine göreli iki bileşenlidir. Eski Nmap ve P2 araç dosyaları yanında `web-<1..65535>-dns.json`, HTTP/Ferox stdout-stderr ve wordlist adları kabul edilir. Süreç stdout/stderr ortak limiti 8 MiB, snapshot limiti 16 MiB'dir; hash ve truncation korunur. Pending kayıt dosyadan önce saklanır. Recovery canonical ad, özel sahiplik/izin, normal dosya/tek hardlink ve symlink reddiyle en çok 8 MiB okur. Yarım görev `interrupted` olur; otomatik yeniden tarama yoktur.

`scans list`, `scans show <id>` ve `report <id> --format json|text` geçmişi gösterir. `--data-dir` dışındaki tüm etkileşimli komutlar (`doctor`, `setup`, `scan`, `scans list`, `scans show`) varsayılan olarak okunabilir Türkçe çıktı üretir; `--lang tr|en` (`MERGEN_LANG`) dili, global `--json` ise makinece okunabilir JSON çıktısını seçer. `report` varsayılanı Schema 1 `json`'dur. `--output` mevcut dosyanın üzerine yazmaz. Başarı 0, çalışma hatası 1, geçersiz girdi/önkoşul 2, kısmi/timeout/çıktı sınırı 3, SIGINT 130'dur. Hatalı görev yalnız bağımlı işi engeller; bağımsız hedefler ve önceki kanıtlar korunur. Kalıcı final durum hatası açık bildirilir; eksik sonuç tamamlandı sayılmaz.

## Kurulum ve önkoşul kontrolü

`mergen doctor` salt okunur çalışır; `--data-dir` veya üst dizinlerini oluşturmaz ve izinleri değiştirmez. Platformu, `PATH` üzerindeki `rustscan`/`nmap`/`feroxbuster`/`bwrap`/`curl`/`getent` araç ve sürümlerini, gerçek Bubblewrap user/PID namespace mount smoke testini, gömülü SecLists wordlist/lisans SHA-256 özetlerini, sistem CA dosyalarını ve veri dizini izinlerini JSON olarak raporlar. Eksik veya hatalı önkoşulda çıkış kodu `2` döner.

`mergen setup [--dry-run] [--yes]` yalnız `config/tool-compatibility.toml` manifestindeki uyumlu Kali APT paketlerini yönetir. `--dry-run` paketleri, simüle edilen bağımlılık/boyutları ve ayrıcalıklı komutu çalıştırmadan gösterir. Uyumlu paketler kuruluysa `sudo`/`apt-get install` çalıştırmaz. Uyumsuz aday sürüm veya simüle edilen paket kaldırma reddedilir (çıkış `2`). Etkileşimsiz değişiklik `--yes` ister; APT için otomatik rollback yoktur, kısmi hata `dpkg-query` farkıyla raporlanır (çıkış `1`). Ayrıntılar [P4 notlarındadır](p4.md).

Güncel kabul ve platform sınırları [P4 notlarında](p4.md) ve [P3 notlarında](p3.md), süreç descendant garantisi [runner notlarında](runner.md) açıklanır. P5 tam VM pilotu, temiz Kali kurulum tekrarı ve Nmap 7.99 kabulü bekler; mevcut Nmap geliştirme sürümü 7.991'dir.
