# MERGEN — Laboratuvar pilotundan güvenilir güvenlik platformuna

## 1. Ürün kararı ve ilk sürümün sınırı

MERGEN’in temel işi: **Kullanıcının belirlediği hedeflerde keşfi yönetmek, sonuçları kanıtlarıyla ilişkilendirmek ve bir sonraki işlemin neden seçildiğini açıklamak.**

Uzun vadede CTF kullanıcıları ve profesyonel pentest ekipleri eşit önemde olacak. İlk teslimat ise **özel kullanımda, izole laboratuvarda doğrulanacak v0.1 pilotu** olacak.

| Konu | Karar |
|---|---|
| Platform | Kali Linux x86_64; gerçek makine veya tam sanal makine |
| Uygulama | Rust, CLI, tek yerel süreç |
| Temel araçlar | RustScan, Nmap, Feroxbuster |
| Veri | SQLite ve dosya tabanlı ham kanıtlar |
| Çıktı | Terminal özeti ve sürümlenmiş JSON raporu |
| Kurulum | Kullanıcının toplu onayından sonra otomatik bağımlılık kurulumu |
| Geliştirme | Tek ürün sahibi, sınırları belirlenmiş paralel AI ajanları |
| Dağıtım | Başlangıçta özel depo ve özel sürüm paketleri |
| Karar motoru | Açıklanabilir, deterministik kurallar; çalışma sırasında LLM bağımlılığı yok |

**MVP’nin tamamlanmış sayılması:** Temiz bir Kali ortamında bağımlılıkları kurulabilen; hedefi tarayan, servisleri tanımlayan, doğrulanmış web servislerinde dizin keşfi yapan, kesintileri doğru yöneten ve sonuçların kaynağını gösteren bir sürüm.

TUI, CVE/CPE, Nuclei, kapsamlı servis modülleri, pasif subdomain keşfi, tarayıcı tabanlı crawling, Windows desteği ve merkezi yönetim sonraki sürümlere bırakılacak. Otomatik kurulum MVP kapsamındadır.

## 2. Kullanıcı akışı ve dış arayüzler

İlk kullanım şu komutlarla tamamlanabilmeli:

```text
mergen doctor
mergen setup
mergen scan 192.168.56.10 --profile standard
mergen scans list
mergen scans show <scan-id>
mergen report <scan-id> --format json --output report.json
```

- `doctor` sistem, araç sürümleri, dosya izinleri, wordlist ve gerekli izolasyon özelliklerini denetler; sistemi değiştirmez.
- `setup` kurulacak paketleri, sürümleri, indirme boyutunu ve gereken yönetici işlemlerini gösterir; tek onaydan sonra uygular.
- `scan` hedefleri, etkin kapsamı, modülleri ve trafik sınırlarını bir kez gösterir. Profilin izin verdiği sonraki keşif adımları ayrıca soru sormadan yürür.
- Etkileşimsiz kullanımda `--yes` gerekir. Bu seçim kapsam genişletmez; yalnız gösterilecek mevcut planı kabul eder.
- `--dry-run` araçları çalıştırmadan ilk görev planını ve koşullu devam kurallarını gösterir.
- Terminal ilerlemesi yüzde uydurmak yerine görev durumu, geçen süre ve bulunan varlık sayısını gösterir.

**İlk profiller:**

| Ayar | `quick` | `standard` |
|---|---|---|
| TCP keşfi | RustScan’in sürümlenmiş ilk 1.000 port listesi | 1–65535 |
| Servis tespiti | Bulunan portlarda hafif Nmap servis tespiti | Aynı |
| HTTP doğrulama | Var | Var |
| Dizin keşfi | Yok | Var |
| Dizin derinliği | — | En fazla 2 alt seviye |
| Kullanım | İlk bakış | Varsayılan laboratuvar keşfi |

İlk sürümde `deep` ve genel amaçlı `custom` profil editörü olmayacak. Kullanıcı port listesi, yerel wordlist, HTTP hızı ve görev süresi gibi sınırlı, doğrulanan seçenekleri değiştirebilecek; harici araçlara serbest argüman aktaramayacak.

**Başlangıç sınırları:**

- Tarama başına en fazla 256 IPv4 hedefi; daha büyük girdiler açık hatayla reddedilir.
- Aynı anda en fazla iki ağ görevi; aynı IP üzerindeki aktif görevler sırayla yürür.
- RustScan bağlantı eşzamanlılığı 64; bu değer saniyedeki bağlantı sayısı olarak sunulmaz.
- HTTP keşfi varsayılan 5 istek/saniye, iki eşzamanlı istek.
- Port keşfi hedef başına 30 dakika; Nmap 10 dakika; dizin keşfi origin başına toplam 30 dakika ile sınırlanır.
- Sınıra ulaşılması “tamamlandı” değil, gerekçesiyle **kısmi sonuç** üretir. Bu sayılar başlangıç ayarlarıdır; performans vaadi değildir.

Kendinden imzalı laboratuvar sertifikaları için `--insecure-tls` sunulur. Varsayılan TLS doğrulaması açıktır; istisna hem ön kontrolde hem Feroxbuster’da aynı uygulanır ve rapora yazılır.

JSON çıktısı `schema_version: 1` taşır. Çıkış kodları: tamamlandı `0`, çalışma hatası `1`, geçersiz girdi/önkoşul `2`, kısmi tarama `3`, kullanıcı iptali `130`.

## 3. Teknik tasarım ve uygulanacak davranışlar

### Çekirdek ve görev akışı

Tek Cargo paketi kullanılacak. CLI, kapsam, görev yürütme, adaptörler, veri ve raporlama ayrı Rust modülleri olacak; başlangıçta mikroservis, dinamik eklenti sistemi veya genel amaçlı iş akışı dili kurulmayacak.

Temel bağımlılıklar: `clap`, `tokio`, `serde`, `serde_json`, `toml`, `rusqlite`, `quick-xml` ve HTTP/TLS için `reqwest`. Rust toolchain ve Cargo bağımlılıkları depoda sabitlenecek.

```mermaid
flowchart LR
    A[Hedef ve profil] --> B[Kapsam ve görev planı]
    B --> C[RustScan]
    C --> D[Nmap]
    D --> E[HTTP doğrulama]
    E --> F[Feroxbuster]
    C --> G[Kanıt ve gözlemler]
    D --> G
    E --> G
    F --> G
    G --> H[SQLite ve JSON raporu]
    G --> I[Gerekçeli sonraki görevler]
    I --> B
```

Karar motoru, gözlemlerden **önerilen görev + gerekçe + kaynak kanıtlar** üretir. İlk kurallar yalnız açık porttan servis tespitine, doğrulanmış HTTP’den dizin keşfine ve uygun dizinden sınırlı alt dizin keşfine geçer.

Port numarası servis kimliği sayılmaz. Nmap’in yalnız port tablosundan yaptığı tahmin ile gerçek probla elde ettiği tanımlama ayrılır. Aynı gözlem tekrar geldiğinde yeni görev çoğaltılmaz.

Adaptörler aracın sürümünü denetler, doğrulanmış görevden komut argümanlarını oluşturur ve çıktıyı ayrıştırır. Süreç başlatma, zaman aşımı, iptal, kayıt ve kaynak sınırları ortak yürütücüde kalır.

### Hedef kapsamı ve web kimliği

- IPv4/CIDR girdisi ağ taraması yetkisini; hostname ve URL girdisi web kimliğini temsil eder.
- Bir alan adına izin verilmesi, çözümlendiği IP’nin bütün portlarını tarama izni sayılmaz. Bunun için IP/CIDR ayrıca kapsamda bulunmalıdır.
- URL’de belirtilen başlangıç yolu korunur; `/app/` girdisi kendiliğinden sitenin tamamına genişletilmez.
- Hariç tutulan hedefler izin verilen hedeflere üstün gelir. Çoklu kapsam `--scope scope.toml` üzerinden verilir.
- Yeni subdomain, DNS cevabı, yönlendirme veya sertifika adı yalnız gözlem olarak kaydedilir; kapsamı genişletmez.
- DNS çözümlemesi hazırlık aşamasında yapılır; adresler, zaman ve kullanılan çözümleyici kaydedilir. Her web görevi belirli IP’ye bağlanır; URL hostname’i, HTTP Host ve TLS SNI korunur.
- IPv6 ilk pilotta açıkça desteklenmez; sessiz IPv6 bağlantısına geçilmez.
- Yönlendirmeler kaydedilir fakat otomatik takip edilmez. Aynı IP’deki farklı sanal hostlar ayrı kalır.

Feroxbuster için Bubblewrap ile göreve özel dosya sistemi görünümü oluşturulacak: temiz HOME/XDG/çalışma dizini, maskelenmiş harici config kaynakları ve sabit DNS eşlemesi. Proxy ortam değişkenleri temizlenecek. Bu kullanım **config ve çözümleme kontrolüdür; ağ çıkışını kernel düzeyinde engelleme garantisi değildir**. Bubblewrap gerekli dosya sistemi görünümünü sağlayabilir. [Bubblewrap açıklaması](https://github.com/containers/bubblewrap/blob/main/README.md)

`doctor` yalnız binary varlığını değil, gereken mount/user namespace işlemlerini gerçekten sınar. Başarısızlık Feroxbuster aşamasını açık gerekçeyle engeller; kullanılabilir port keşfi sonuçları korunur.

### Araç adaptörleri

**RustScan**

- Yalnız port keşfi yapar; kendi Nmap ve script çağrıları kapatılır.
- `--greppable --scripts none --no-config` kullanılır.
- Makine çıktısı JSON varsayılmaz; desteklenen sürümün gerçek çıktısı fixture’larla ayrıştırılır.
- Yalnız önceden doğrulanmış IP ve port listeleri alır.

**Nmap**

- Ayrıcalıksız TCP connect ve hafif servis tespiti kullanılır: `-sT -Pn -n -sV --version-light`.
- Yalnız RustScan’in bulduğu portlar incelenir; çıktı XML olarak alınır.
- `-A`, genel script seçimi ve `--allports` kullanılmaz.
- Servis tespiti aktif prob gönderir; `-sV` sürüm tespitine ait NSE davranışını da içerebildiğinden “script çalışmaz” veya “pasif kontrol” olarak tanıtılmaz. [Nmap servis tespiti](https://nmap.org/book/man-version-detection.html), [NSE davranışı](https://nmap.org/book/nse-usage.html)

**Feroxbuster**

- Tek origin ve yerel wordlist ile çalışır; JSON satırları kayıt türüne göre ayrıştırılır.
- Redirect, link çıkarma, proxy/replay ve dinamik kelime/uzantı toplama kapalıdır; yalnız GET kullanılır.
- Yerleşik recursion kapatılır. Alt dizin görevlerini MERGEN kapsam kontrolünden geçirerek, derinlik ve toplam süre sınırı içinde üretir.
- Aynı origin için tek Feroxbuster görevi çalışır. Böylece aracın **dizin başına** uyguladığı hız sınırı kontrol edilebilir. [Feroxbuster hız sınırı](https://epi052.github.io/feroxbuster-docs/examples/rate-limit/)
- Global, kullanıcı, binary yanı ve çalışma dizini config’lerinin etkisi izole edilir; yalnız temiz HOME yeterli kabul edilmez. [Config arama sırası](https://epi052.github.io/feroxbuster-docs/configuration/ferox-config-toml/)

Soft-404 için üç rastgele bulunmayan yol referans olarak ölçülür. Aday yanıtlar aynı HTTP bütçesiyle doğrulanır; referanslarla aynı durum ve gövde özetini verenler soft-404 grubunda gösterilir. Belirsiz ve dinamik yanıtlar kesin olarak elenmez. Filtrelenen kayıtlar silinmez; yalnız `200` yanıtı güvenlik bulgusu sayılmaz.

### Veri, kanıt ve hata davranışı

| Kayıt | Sorumluluk |
|---|---|
| `Scan` | Kapsam/profil anlık görüntüsü, sürümler, zamanlar ve toplam durum |
| `Task` | Modül, hedef, bağımlılıklar, gerekçe, etkin ayarlar ve sonuç |
| `Asset / Service / Endpoint` | IP, hostname, servis ve URL kimlikleri ile ilişkileri |
| `Observation` | Araçtan alınan ölçüm ve kaynağı |
| `Evidence` | Ham çıktı dosyası, SHA-256, ilgili konum ve kesilme bilgisi |
| `Finding` | Kanıtlardan çıkarılan değerlendirme; önem ve doğrulama durumu |

Açık port, HTTP yanıtı ve keşfedilen yol gözlemdir; kendiliğinden zafiyet değildir. `potential`, `needs_verification`, `confirmed`, `not_affected`, `unknown` durumları görev başarısından ayrı tutulur. MVP, CVE sonucu üretmez.

SQLite tek yazıcı üzerinden kullanılır; görev sonucu ve ilişkili gözlemler transaction ile kaydedilir. Ham çıktılar ayrı dosyalarda akış halinde tutulur. Araç sürümü, etkin argümanlar, adaptör sürümü, wordlist özeti ve profil her taramada saklanır.

Görevler `pending`, `running`, `succeeded`, `failed`, `cancelled`, `skipped`, `interrupted` durumlarını taşır. Hatalı görev yalnız ona bağlı işleri engeller; bağımsız işler sürer.

- Süreçler shell komut metniyle değil, executable ve argüman dizisiyle başlatılır.
- stdout/stderr eşzamanlı tüketilir; çıktı bütçesi aşılırsa görev durdurulur ve kısmi kanıt korunur.
- İptalde süreç grubuna önce sonlandırma sinyali, beş saniye sonra gerekirse zorunlu sonlandırma uygulanır.
- Uygulama yeniden açıldığında yarım kalan görevler `interrupted` olur; otomatik yeniden tarama yapılmaz.
- Bozuk/kesik XML veya JSON, boş başarılı sonuç gibi raporlanmaz.
- Disk dolması yeni işleri durdurur; önceki veriler korunur.
- Veri dizinleri yalnız kullanıcıya açık olur; terminal kontrol karakterleri temizlenir. Telemetri ve otomatik dış veri aktarımı bulunmaz.

### Kurulum ve sürüm uyumluluğu

İlk doğrulama matrisi **RustScan 2.4.1, Nmap 7.99 ve Feroxbuster 2.13.1** üzerinden kurulacak. Bunlar güncel Kali araç sayfalarında listeleniyor; birlikte çalışma kabulü ayrıca laboratuvarda yapılacak. [RustScan](https://www.kali.org/tools/rustscan/), [Nmap](https://www.kali.org/tools/nmap/), [Feroxbuster](https://www.kali.org/tools/feroxbuster/)

- Araçlar ve Bubblewrap resmi Kali APT kaynaklarından kurulur; MERGEN paketine gömülmez.
- `setup` önce aday paketleri ve bağımlılık değişikliklerini çözümler. Test edilmiş uyumluluk listesine uymayan sürümü sessizce kurup çalıştırmaz.
- Genel sistem yükseltmesi, depo ekleme veya ilgisiz paket kaldırma yapılmaz.
- Küçük web wordlist’i, SecLists’in sabit commitinden alınan dosya olarak SHA-256 ve lisans bilgisiyle yönetilir; bütün koleksiyon indirilmez.
- Paket kurulumu başarısızsa yapılan değişiklikler raporlanır. Sistem paketlerine genel rollback garantisi verilmez.
- İlk kabul ortamının Kali VM snapshot’ı ve tam paket envanteri saklanır. Böylece rolling depo değişimleri test ortamını belirsizleştirmez.

## 4. Geliştirme sırası ve AI ajanlarıyla çalışma

Her aşama çalışan bir ara teslimat üretir. Sonraki aşama, öncekinin kabul testi geçmeden birleşmez.

| Aşama | Teslimat | Çıkış ölçütü |
|---|---|---|
| **P0 — Sözleşmeler ve laboratuvar** | CLI sözleşmesi, kapsam kuralları, veri modeli, sabit test hedefleri, araç uyumluluk manifesti | Beklenen envanter ve başarısızlık senaryoları test verisi olarak tanımlı |
| **P1 — İlk uçtan uca akış** | Nmap → ayrıştırıcı → SQLite → JSON; ortak süreç yürütücü | Tek hedefte kanıtlı envanter; iptal ve araç hatası doğru kaydediliyor |
| **P2 — Port keşfi ve kararlar** | RustScan, profiller, görev bağımlılıkları, tekrar önleme | Yanlış porttaki servis doğru tanımlanıyor; aynı görev çoğalmıyor |
| **P3 — Web keşfi** | HTTP doğrulama, DNS sabitleme, Feroxbuster, soft-404, config izolasyonu | Bilinen yollar bulunuyor; kapsam dışı yönlendirme takip edilmiyor |
| **P4 — Otomatik kurulum** | `doctor`, onaylı `setup`, wordlist yönetimi | Temiz Kali’de kurulum ve tekrar çalıştırma başarılı |
| **P5 — Pilot sürüm** | Hata matrisi, performans ölçümü, özel binary paketi, kullanım dokümanı | Kabul testleri ve uçtan uca laboratuvar tekrarı geçiyor |

**Ajan iş bölümü:**

- Çekirdek ajan: kapsam, ortak modeller, görev yürütücü ve SQLite.
- Adaptör ajanı: sabit sözleşmelere göre araç entegrasyonları ve parser fixture’ları.
- Doğrulama ajanı: bağımsız test hedefleri, hata enjeksiyonu ve değişiklik incelemesi.
- Ürün sahibi: kapsam değişiklikleri, kullanıcı deneyimi ve sürüm kabulü.

Ajanlar aynı dosyada paralel değişiklik yapmayacak; ayrı branch/worktree kullanacak. Ortak arayüzleri değiştiren işler önce birleşecek. Her görev, kapsamı, kabul testi ve değiştirebileceği bileşenlerle tanımlanacak.

Bir ajan kendi ürettiği parser çıktısını tek doğruluk kaynağı olarak kullanmayacak; fixture’lar gerçek araç çıktıları ve bağımsız laboratuvar beklentileriyle doğrulanacak.

Haftalık insan çalışma süresi belirtilmediği için kesin tarih taahhüdü verilmeyecek. P1 ve P2’de gerçekleşen geliştirme, inceleme ve düzeltme süreleri ölçülerek kalan takvim çıkarılacak. AI ajanlarının paralelliği, entegrasyon ve insan incelemesini ortadan kaldıran bir hız çarpanı sayılmayacak.

## 5. Kabul testleri, yayın ve sonraki aşamalar

| Senaryo | Geçme şartı |
|---|---|
| Yanlış portta servis | HTTP ve SSH standart dışı portlarda kanıta göre tanımlanır |
| Eksik servis kanıtı | Port adı tahmini doğrulanmış servis gibi gösterilmez |
| Virtual host | Aynı IP’deki iki hostname ayrı endpoint ve kanıt taşır |
| DNS değişimi | Görev, başlangıçta sabitlenen IP’ye bağlanır |
| Kapsam dışı yönlendirme | Dış hedefteki test dinleyicisi istek almaz; yönlendirme raporda görünür |
| Zararlı/istenmeyen config | Kullanıcı config’indeki proxy, redirect ve ek hedefler görevi etkileyemez |
| Laboratuvar TLS | Doğrulama hatası anlaşılırdır; açık istisna iki web aşamasına da uygulanır |
| Dizin keşfi | Bilinen yollar bulunur; derinlik ve süre sınırları aşılmaz |
| Soft-404 | Sabit sahte sayfalar gruplanır; aynı uzunluktaki gerçek sayfa otomatik silinmez |
| Araç çökmesi ve timeout | Bağımsız işler devam eder; eksik tarama tam başarı sayılmaz |
| İptal ve ana süreç ölümü | Test edilen araçların alt süreçleri ve görev dosyaları sahipsiz kalmaz |
| Bozuk çıktı/disk dolması | Önceden kaydedilen sonuçlar korunur; hata açık raporlanır |
| Tekrar üretilebilirlik | Aynı fixture’da zaman ve kimlikler hariç normalize sonuçlar eşleşir |
| Kurulum | Temiz Kali’de onaylı kurulum çalışır; ikinci çalıştırma gereksiz değişiklik yapmaz |

CI’da biçim kontrolü, Clippy ve birim/fixture testleri çalışır. Gerçek ağ ve süreç testleri sabit Linux laboratuvarında yapılır; internet hedeflerine bağlı regresyon testi kullanılmaz.

Pilot kabulü için laboratuvar matrisi art arda üç kez geçmeli. MERGEN ve çocuk süreçlerin bellek kullanımı, süreleri, gerçek HTTP istek sayıları ve başarısız görevleri ölçülmeli; sonuçlar sürüm kaydına eklenmeli.

İlk paket binary, checksum, uyumluluk manifesti, kurulum talimatı ve örnek rapor içerecek. Tarama verileri sürüm paketine veya depoya eklenmeyecek.

**MVP sonrasındaki sıra:**

1. **Profesyonel kullanım eşiği:** İşletim sistemi düzeyinde ağ erişim sınırı, VPN/topoloji testleri, hassas kanıt yönetimi ve HTML rapor.
2. **Keşif genişlemesi:** DNS/subdomain, URL toplama ve ihtiyaç sırasına göre servis modülleri.
3. **Analiz ve doğrulama:** CVE/CPE adayları, seçilmiş Nuclei kontrolleri ve hedef/parametre/şablon içeriğine bağlı onaylar.
4. **Arayüz:** Çekirdek akış kararlı olduktan sonra aynı uygulama servislerini kullanan TUI.

Kamuya veya ticari dağıtıma geçmeden önce üçüncü taraf lisansları ayrıca incelenecek. Nmap’in NPSL koşulları, harici süreç olarak çağrılmasının lisans konusunu kendiliğinden çözdüğü varsayımıyla geçiştirilmeyecek. [Nmap lisans koşulları](https://nmap.org/book/man-legal.html)

**Bu aşamada kod yazılmadı ve canlı Kali testleri yapılmadı; tasarım upstream belgeleri ve kaynak incelemesine dayanıyor.**  
**Temel risk:** v0.1 uygulama düzeyinde kapsam kontrolü sağlar; müşteri ortamı için gerekli kernel düzeyindeki ağ sınırı doğrulanana kadar laboratuvar pilotu olarak kalır.
