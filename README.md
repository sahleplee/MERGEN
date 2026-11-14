# MERGEN

MERGEN, yetkili güvenlik değerlendirmeleri için kapsamı, keşfi ve kanıtları yönetmeyi hedefleyen Rust CLI projesidir. İlk hedef Kali Linux x86_64'tür. Kodlama P1 altyapısına geçiyor; P0 kapsam/profil önizlemesi ve sözleşmeleri mevcut, ağ taraması henüz çalıştırılamaz.

## Şu an kullanılabilen davranış

`scan --dry-run` hedef/kapsam girdisini doğrular ve seçilen profilin sınırlarını JSON olarak gösterir. Ağ bağlantısı açmaz ve harici araç başlatmaz. Şu anda `quick` ve `standard` profilleri, `--scope` TOML dosyası ve sınırlı önizleme seçenekleri kullanılabilir.

Örneğin `scope.toml`:

```toml
allow = ["192.0.2.10", "http://web.lab.test/app/"]
exclude = ["192.0.2.20"]
```

Önizleme:

```sh
cargo run --locked -- scan --scope scope.toml --profile standard --dry-run
```

Bu girdi için kapsamın ve standard profilinin ilgili JSON çıktısı:

```json
{
  "stage": "P0",
  "scope": {
    "network": ["192.0.2.10"],
    "web": [{"kind": "url", "value": "http://web.lab.test/app/"}],
    "excluded": ["192.0.2.20"]
  },
  "profile": "standard",
  "limits": {
    "tcp_ports": "all",
    "max_network_tasks": 2,
    "rustscan_connections": 64,
    "http_requests_per_second": 5,
    "http_concurrency": 2,
    "directory_depth": 2,
    "port_discovery_seconds": 1800,
    "service_detection_seconds": 600,
    "directory_seconds": 1800
  },
  "port_override": [],
  "wordlist_override": null,
  "insecure_tls": false,
  "execution_available": false,
  "planned_stages": {
    "port_discovery": true,
    "service_detection": "requires discovered TCP ports",
    "http_verification": "requires web scope and an authorized web target",
    "directory_discovery": "requires verified HTTP"
  }
}
```

Kapsamda `allow` izin verilen hedefleri belirtir, `exclude` hariç tutmaları belirtir; hariç tutmalar önceliklidir. IP/CIDR ağ kapsamıdır, hostname ve URL yalnız web kimliği oluşturur. Bu bir laboratuvar örneğidir; hedefleri yalnız yetkiniz olan ortamlarda kullanın. Ayrıntılar ve P0 sınırlamaları için [kapsam sözleşmesine](docs/contracts.md) bakın.

## Geliştirici komutları

Rust 1.100.0 toolchain'i ve `rustfmt`/`clippy` bileşenleri `rust-toolchain.toml` içinde sabitlidir. Depo kökünde:

```sh
cargo fmt --all -- --check
cargo check --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

İsteğe bağlı geliştirme cache'i `/tmp/mergen-dev` altında tutulabilir; geçici dizinin yeniden başlatmalar boyunca saklanacağına veya otomatik silineceğine güvenmeyin.

## Henüz uygulanmayanlar

Gerçek `scan`, `doctor`, `setup`, `scans list/show` ve `report` sözdizimleri P0'da tanınsa da henüz kullanılamaz. Tam tarama akışı, araç kurulumu, kayıt/geçmiş ve rapor üretimi sonraki geliştirme aşamalarındadır. Geliştirme aşamaları ve test durumları [durum sayfasında](docs/status.md), ajan çalışma kuralları [iş akışında](docs/agent-workflow.md) listelenir.
