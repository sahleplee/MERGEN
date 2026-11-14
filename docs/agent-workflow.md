# Ajan çalışma akışı

## Roller

- **Astra:** görev promptlarını ve kabul ölçütlerini yazar, işi koordine eder, entegrasyonu ve review'ü yönetir.
- **Sol:** karmaşık Rust çekirdeği, ortak modeller, yürütücü ve adaptör tasarımı gibi sınırları belirlenmiş teknik işleri üstlenir.
- **Luna:** küçük, bağımsız ve sınırları belirli belgeler, manifestler veya basit bakım işleri yapar; çekirdek sözleşmeleri tek başına değiştirmez.

Roller görev bazında atanır. Sahiplik ve kabul kapıları değişiklik başlamadan önce promptta belirtilir.

## Çalışma kuralları

1. Her ajan ayrı branch ve worktree'de çalışır. Aynı anda iki ajan aynı dosyayı sahiplenmez.
2. Her görev izin verilen dosyaları, bağımlı sözleşmeleri ve ölçülebilir kabul koşullarını listeler. Ortak sözleşme değişikliği önce koordine edilir.
3. Değişiklik sahibi kendi çalışmasını doğrular ve kullanılan komutlarla sonucu bildirir. Review sahibi doğrulamayı bağımsız tekrarlar; üreten ajanın test sonucu tek kabul kanıtı değildir.
4. Entegrasyon öncesi review; kapsam, hata davranışı, veri kaybı, güvenlik etkisi ve dosya sahipliğini kontrol eder. Bulgular giderilmeden birleştirme yapılmaz.
5. Her aşamanın kabul kapısı [durum tablosundaki](status.md) ölçütlerdir. Sonraki aşama, önceki aşama doğrulanıp kabul edilmeden başlamaz.

## Kabul raporu

Her teslimat değişen dosyaları, doğrulama komutlarını ve sonuçlarını, bilinen sınırlamaları ve açık kalan riskleri bildirir. Gerçek araç veya laboratuvar kanıtı yoksa uyumluluk/başarı durumu `pending` kalır; plan, tamamlanmış çalışma gibi sunulmaz.
