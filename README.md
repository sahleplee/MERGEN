# MERGEN

MERGEN, kullanıcının belirlediği kapsamda güvenlik keşfini yönetmeyi, sonuçları kanıtlarıyla saklamayı ve sonraki adımları açıklamayı hedefleyen bir Rust CLI projesidir. Proje şu anda P0 sözleşme ve laboratuvar hazırlığı aşamasındadır; çalışan tarama özellikleri henüz yoktur.

İlk hedef platform Kali Linux x86_64'tür. Gelecekte planlanan akış `doctor` ile önkoşulları denetleme, `setup` ile onaylı bağımlılıkları kurma, `scan` ile kapsamlı keşif yapma ve `scans`/`report` ile sonuçları görüntüleme adımlarını içerir. Bu komutlar tasarım hedefidir, mevcut özellik değildir.

Geliştirme durumu için [P0–P5 tablosuna](docs/status.md), ajanlarla çalışma kuralları için [iş akışına](docs/agent-workflow.md) bakın.
