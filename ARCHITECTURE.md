# Wings-Rust Architecture & Module Plan

Uygulanan özellikler, test kanıtları ve açık işler için [Go ve Rust uyumluluk matrisine](tests/UYUMLULUK.md) bakın.

Bu doküman, Go tabanlı [Pterodactyl Wings](../wings) altyapısının Rust karşılığı olan `wings-rust` projesinin mimarisini, modül eşlemesini ve aşamalı geliştirme planını tanımlar.

## 1. Go → Rust Modül Eşlemesi

| Go (`wings`) | Rust (`wings-rust`) | Sorumluluk | Hedef Kütüphaneler (Crate) |
| :--- | :--- | :--- | :--- |
| `cmd/` | `src/cmd/` | CLI komutları (`version`, `configure`, `diagnostics`, daemon başlatma) | `clap`, `tracing-subscriber` |
| `config/` | `src/config/` | `config.yml` şeması ve doğrulama | `serde`, `serde_yaml` |
| `remote/` | `src/panel/` | Pterodactyl Panel REST istemcisi (sunucu listesi, aktivite, kurulum/yedek bildirimi) | `reqwest` (rustls) |
| `environment/` | `src/environment/` | Konteyner yaşam döngüsü, stats akışı, ağ/tahsisat yönetimi | `bollard` (Faz 2) |
| `server/` | `src/server/` | Sunucu state makinesi, konsol buffer, dosya sistemi, kurulum, yedek, transfer | `tokio`, `walkdir` |
| `parser/` | `src/parser/` | Egg config dosyası dönüştürücüleri (`file`, `yaml`, `json`, `ini`, `properties`, `xml`) | `serde_yaml`, `serde_json`, `quick-xml`, `rust-ini` |
| `router/` | `src/router/` | HTTP + WebSocket API, JWT/Bearer kimlik doğrulama, dosya yükleme/indirme | `axum`, `tower-http`, `jsonwebtoken` |
| `sftp/` | `src/sftp/` | Gömülü SFTP sunucusu, kota ve denylist kontrolleri | `russh`, `russh-sftp` (Faz 4) |
| `events/` | `src/events/` | Asenkron event bus (status, console output, stats) | `tokio::sync::broadcast` |
| `internal/database` | `src/database/` | Yerel SQLite durum ve aktivite kaydı | `sqlx` (Faz 2+) |
| `system/` | `src/system/` | Ortak hata tipleri (`WingsError`), sürüm sabitleri, kilit/rate-limit yardımcıları | `thiserror` |

## 2. Eşzamanlılık ve Veri Akışı Modeli

```
Pterodactyl Panel ──(REST / JWT)──▶ src/router (Axum) ──▶ src/server (ServerManager)
                                          │                        │
                                   (WebSocket)                     ▼
                                          ▲              src/environment (Docker / Bollard)
                                          │                        │
                                   src/events (broadcast) ◀────────┘
```

- **Asenkron Çalışma Zamanı:** Tüm I/O (HTTP, WebSocket, Docker stream, SFTP, Panel çağrıları) `tokio` üzerinde çalışır.
- **Paylaşılan Durum:** `ServerManager`, sunucu kayıtlarını `Arc<RwLock<HashMap<String, ServerRecord>>>` ile yönetir; her sunucunun konsol/durum olayları `EventBus` (`tokio::sync::broadcast`) üzerinden WebSocket istemcilerine yayınlanır.
- **Güvenlik Sınırı:** Dosya sistemi ve SFTP işlemleri `root_directory` / `volumes` dışına çıkmayı engelleyen canonical path doğrulaması ile izole edilir.

## 3. Aşamalı Geliştirme Planı

### Faz 1: Çekirdek İskelet ve Panel Kontratı
- `config.yml` tam şema uyumluluğu ve `configure` / `diagnostics` CLI komutları
- `src/panel/` ile Panel'den node ve sunucu konfigürasyonlarını çekme
- `src/router/` üzerinde Bearer token + JWT doğrulama middleware'i
- `GET /api/system` ve temel sunucu listeleme endpoint'leri

### Faz 2: Docker & WebSocket Konsol
- `bollard` entegrasyonu (`src/environment/`): konteyner oluşturma, başlatma, durdurma, öldürme, log ve stats stream
- `GET /api/servers/:id/ws` WebSocket bağlantısı ve `EventBus` köprüsü
- `src/database/` (SQLite) ile yerel durum kalıcılığı

### Faz 3: Dosya Yönetimi, Parser ve Arşivleme
- Güvenli dosya okuma/yazma/silme/yeniden adlandırma ve `denylist` kontrolü
- `src/parser/` altında `yaml`, `json`, `ini`, `properties`, `xml` ve regex tabanlı `file` parser'ları
- Sıkıştırma/açma (`zip`, `tar.gz`) ve sunucu kurulum (`installer`) akışı

### Faz 4: SFTP, Yedekleme ve Transfer
- `russh` + `russh-sftp` ile SFTP sunucusu, disk kotası ve izin kontrolleri
- Yerel ve S3 uyumlu yedekleme (`backup`) ve node'lar arası transfer (`transfer`)
- Go `wings` test senaryolarına karşılık gelen entegrasyon/kontrat testleri
