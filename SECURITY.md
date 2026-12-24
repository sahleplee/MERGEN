# Güvenlik Politikası / Security Policy

## Desteklenen Sürümler / Supported Versions

| Sürüm | Durum |
|---|---|
| `0.1.x` | Aktif olarak destekleniyor |

## Güvenlik Açığı Bildirimi

MERGEN içinde bir güvenlik açığı (ör. kapsam aşımı, komut enjeksiyonu, izolasyon atlatma, XML/JSON ayrıştırma hatası veya güvenli olmayan dosya izinleri) keşfederseniz lütfen **herkese açık bir GitHub issue açmayın**.

Bunun yerine deponun **GitHub Security Advisories** ("Report a vulnerability") bölümünden özel bildirim gönderin ve mümkünse şu bilgileri ekleyin:
- Etkilenen commit / sürüm ve çalıştırma ortamı (ör. Kali Linux x86_64, araç sürümleri)
- Yeniden üretme adımları veya minimal örnek girdi
- Beklenen ve gözlemlenen davranış, olası etki

## Yalnızca Yetkili Kullanım

MERGEN **yalnızca açık yazılı izinle** yürütülen laboratuvar çalışmaları ve yetkili güvenlik değerlendirmeleri için geliştirilmiştir. İzinsiz sistemlerde kullanılması kullanıcı sorumluluğundadır.

## Güvenlik Modeli ve Bilinen Sınırlar

- Kapsam kontrolü uygulama düzeyinde uygulanır (`allow` / `exclude`, IPv4 pin, redirect kapalı); çekirdek (kernel) düzeyinde tam ağ çıkışı engelleme garantisi vermez.
- `bubblewrap`, Feroxbuster çalışırken kullanıcı yapılandırma dosyalarını ve DNS çözümlemesini izole etmek için kullanılır.
- Tarama ve CVE eşleştirme sırasında dış ağa çıkılmaz; NVD/KEV/EPSS/Debian güncellemeleri yalnızca kullanıcının açık `mergen cve update` komutuyla ve HTTPS üzerinden yapılır.
- Tarama verileri ve ham kanıtlar kullanıcıya özel `0700` / `0600` izinli veri dizininde saklanır (`XDG_DATA_HOME/mergen` veya `$HOME/.local/share/mergen`).
- Pasif çerez denetimi yalnızca çerez **adını** ve eksik güvenlik bayraklarını kaydeder; ham çerez değerlerini asla raporlamaz.

---

## English Summary

Please do **not** open public issues for security vulnerabilities. Use **GitHub Security Advisories** (*Report a vulnerability*) to disclose scope bypasses, command injection, isolation issues, parser bugs, or unsafe file permissions privately. MERGEN is intended strictly for **authorized security testing and lab environments**. Scans never access external networks; scope enforcement is application-level, and Bubblewrap isolates Feroxbuster configuration and DNS resolution.
