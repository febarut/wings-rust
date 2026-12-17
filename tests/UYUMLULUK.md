# Go Wings → Rust uyumluluk matrisi

**17 Aralık 2026 · İstanbul** · [Test bazında kanıtlar](#test-kayıtları) · [Çalıştırma rehberi](README.md) · [Çekirdek cgroup rehberi](kernel/README.md) · [Modül eşlemesi](../ARCHITECTURE.md)

## Hazırlık durumu

**İlk 32 bulgu için 32/32 Testli ve 0 Kısmi durumuna ulaşıldı, ancak bu genel üretim eşdeğerliği anlamına gelmez.** Beşinci doğrulamada eklenen 3 gerçek çekirdek testiyle (294–296) Rust envanteri 296 teste çıktı, QEMU cgroup v1/v2 çekirdek testleri ile ayrı Docker, WSL ve Go ↔ Rust ikili karşılaştırmaları (`compare_daemons.py`, `compare_s3.py`, `compare_panel.py`) geçti. Bu turda Windows, ACME (Pebble), canlı AWS tekrarı ve CPU yük kıyaslaması yapılmadı.

[Sonuçlar](#sonuç-defteri) · [32 bulgu](#32-bulgu) · [Ek kapsam](#ilk-32-madde-dışındaki-kapsam) · [Test kayıtları](#test-kayıtları)

## Açık işler

Parantez içindeki numaralar denetim maddeleridir. Önerilen öncelik sırasıyla ilerle. İlgili davranış doğrulandığında sonucu ve sürümü kaydet.

### Uygulamada görülen farklar

- [x] **(1) SFTP dosya güvenliği** — Linux `stat`, `lstat` ve `opendir` sabitlenmiş `dirfd` üzerine alındı; zorunlu çift mod (`openat2` ve `openat`) altında eşzamanlı üst dizin değiştirme yarış testleri (`sftp_race`) geçti.
- [x] **(23) HTTP bağlantıları** — Varsayılan 120 sn keep-alive boşta kalma ve 10 sn istek başlığı süre sınırları (testlerde kısaltılmış sürelerle) düz HTTP, TLS, ikinci istek başlığı, akışlı yükleme, duraklatılmış yanıt gövdesi, WS yükseltme ve HTTP/2 için doğrulandı.
- [x] **(11) Arşivler** — ZIP (Unix sembolik bağlantıları, izin ve zaman damgası), TAR, gzip, bzip2, xz, zstd, RAR, 7z, tar.lz4 ve tar.br açma ile güvenlik/kota testleri geçti. Şifreli ve solid RAR arşivleri desteklenmiyor; Windows sembolik bağlantıları ayrı.

### Uygulaması bulunan, doğrulaması eksik işler

- [x] **(8) Dosya sahipliği** — Root ortamında (UID 12345 / GID 12346) ve rootless ortamda (`rootless`, 6 entegrasyon testi) HTTP, SFTP, parser, korumalı yedek geri yükleme, aktarım ve genel yapılandırma doğrulandı.
- [x] **(14) CPU burst** — Ubuntu Linux `6.8.0-151-generic` `x86_64` QEMU TCG misafirinde gerçek cgroup v1 ve v2 altında `kernel_burst::kernel_burst_reset` (294) ve Go `TestWingsKernelParity` geçti: aktif burst (`80000`) varken `40000` kotasını çekirdek `EINVAL` ile reddetti; `80000` → `0` sıfırlaması sonrası kota `40000`’a düşürülüp `20000` burst yeniden uygulandı ([kernel/README.md](kernel/README.md)). CPU yük kıyaslaması yapılmadı.
- [x] **(15) Docker bağlantısı** — Yerel Docker API taklidi (`reattach`) ile akış kopmasında yeniden bağlanma, denemeler tükendiğinde güvenli sonlandırma ve durmuş konteynerin çevrimdışı işaretlenmesi doğrulandı.
- [x] **(20) Kurulum limitleri** — Aynı QEMU cgroup v1/v2 ortamında `kernel_installer::kernel_installer_burst` (295) ve `server::installer::tests::kernel_installer_pid_lookup` (296) geçti, ayrı Go `TestWingsKernelParity` ise `cpuBurstMicroseconds` ve `writeBurstFile` yardımcılarını doğrudan çağırarak geçti. `enabled=true` ve `percent=0` iken kota pozitifse önceki burst `0`’a temizleniyor, `enabled=false` veya `cpu_quota<=0` iken mevcut değer değiştirilmiyor, `150%` değeri `200000` ile kırpılıyor ve yalnızca Rust tarafındaki sahte Unix soketi Docker `inspect` yanıtıyla gerçek misafir PID’i okunup `50000` yazılıyor. Ayrı gerçek Docker `installer_limits` (2/2, burst devre dışı) ve WSL yardımcısı da geçti.
- [x] **(22) Büyük dosyalar** — Önceki Linux `--ignored` koşusunda 3 izole `large_io` ölçümü geçti: HTTP (48 MiB, tepe RSS 33.35 MiB, geçici disk 0), yerel taklit çok parçalı S3 (36.03 MiB, tepe RSS 28.00 MiB, geçici disk 36.03 MiB), aktarım (36.00 MiB, tepe RSS 31.85 MiB, geçici disk 0); tümünde bitiş geçici disk 0. Geçici dizin örneklemesi, süreç `VmHWM` ve yerel Panel taklidi kullanıldı; RustFS veya AWS tekrarı yapılmadı.
- [x] **(31) Aktivite** — Güç, komut ve yükleme olayları gerçek WS, HTTP, SQLite, Panel taklidi ve `MockProcessEnv` ile 10 ardışık koşuda doğrulandı.

**S3 uyumlu depolama testi yapıldı ve geçti.** 5. doğrulamada final Go `1.26.9` ve Rust debug ikilileriyle `compare_s3.py` (HTTPS/WSS ve RustFS, ikili başına 117 kontrol, fark yok) geçti. Önceki RustFS iki parçalı yükleme ve geri yükleme eşleşmesi ile yerel HTTP testleri de geçerlidir. Canlı AWS hesabı bu senaryonun dışında.

## Sonuç defteri

| Kapsam | Son başarılı sonuç | Hangi sürüm için geçerli? | Karar |
|---|---|---|---|
| QEMU Linux `6.8.0-151-generic` `x86_64` (cgroup v1 & v2) | 3/3 Rust çekirdek testi (294–296: `kernel_burst_reset`, `kernel_installer_burst`, `kernel_installer_pid_lookup`) + Go `TestWingsKernelParity` geçti | 17 Aralık 2026 · 5. doğrulama | Geçti |
| Docker, Alpine 3.21 (ek `--ignored`) | 2/2 `installer_limits` geçti (limit/günlük + tam installer betiği, burst devre dışı; CPU yük kıyaslaması yok) | 17 Aralık 2026 · 5. doğrulama | Geçti (burst devre dışı) |
| Linux, WSL Ubuntu (seçili paket) | 268 lib geçti (1 yoksayılan çekirdek testi, 1 filtrelenen `s3_part_upload`) + 1 `installer_limits` yardımcısı geçti | 17 Aralık 2026 · 5. doğrulama | Geçti |
| Go ↔ Rust HTTP ve WS (`compare_daemons.py`) | İkili başına 117/117 kontrol, sıfır fark | 17 Aralık 2026 · 5. doğrulama (`194f95e8...` / `ccfc6998...`) | Geçti |
| Go ↔ Rust HTTPS, WSS ve RustFS (`compare_s3.py`) | İkili başına 117/117 kontrol, sıfır fark | 17 Aralık 2026 · 5. doğrulama (`194f95e8...` / `ccfc6998...`) | Geçti |
| Panel ve MariaDB (`compare_panel.py`) | Yerel resmî Panel + MariaDB: yapılandırma, sync, yeniden kurulum, SFTP eşleşti | 17 Aralık 2026 · 5. doğrulama (`194f95e8...` / `ccfc6998...`) | Geçti |
| Linux, WSL Ubuntu | 268 birim + 13 entegrasyon geçti (2 `activity_delivery`, 1 `installer_limits` yardımcısı, 2 `reattach`, 6 `rootless`, 2 `sftp_race` — her iki modda 5 ek tekrarda daha geçti; 1 hariç: `s3_part_upload`) | 17 Aralık 2026 · 4. doğrulama (tarihsel) | Geçti |
| Docker, Alpine 3.21 (ek `--ignored`) | 2/2 `installer_limits` geçti (tekrar koşusunda da geçti; limit/günlük + tam installer betiği, burst devre dışı; WSL’de devredilmiş yazılabilir cgroup yok, v1 yok, gerçek çekirdek burst yok) | 17 Aralık 2026 · 4. doğrulama | Geçti (burst devre dışı) |
| Linux, WSL Ubuntu (`large_io`, `--ignored`) | 3/3 geçti (HTTP 48 MiB RSS 33.35 MiB / geçici 0; yerel taklit S3 36.03 MiB RSS 28.00 MiB / geçici 36.03 MiB; aktarım 36.00 MiB RSS 31.85 MiB / geçici 0; bitiş geçici 0; RustFS/AWS tekrarı yok) | 17 Aralık 2026 · önceki Linux koşusu | Geçti |
| Windows GNU | 252 birim + 4 entegrasyon geçti (2 `activity_delivery`, 2 `reattach`; 28 yeni Windows geçişi, 2 ZIP testi `#[cfg(unix)]`; 0 hata, 1 hariç: `s3_part_upload`) | 17 Aralık 2026 · 4. doğrulama | Geçti |
| Linux, WSL Ubuntu | 240 birim geçti (1 hariç: `s3_part_upload`, otomatik mod), 2/2 `activity_delivery` (10 ardışık koşu) | 17 Aralık 2026 · güncel derleme | Geçti |
| Windows GNU | 226 birim + 2 `activity_delivery` geçti (1 hariç: `s3_part_upload`) | 17 Aralık 2026 · güncel derleme | Geçti |
| Linux root (`euid == 0`) | 5/5 `ownership` geçti (`--ignored`, UID 12345 / GID 12346; rootless yok) | 17 Aralık 2026 · güncel derleme | Geçti |
| Docker, Alpine 3.21 | 1/1 `installer_limits` geçti (`--ignored`, CPU/RAM/PID/günlük; burst ve tam installer yok) | 17 Aralık 2026 · SFTP birleştirme öncesi | Geçti |
| Windows GNU | 226 geçti, 1 hariç | Hydrogen incelemesi · yerel test ikilisi | Geçti |
| Linux, WSL Ubuntu | 236 geçti, 1 hariç | Hydrogen incelemesi · yeniden derleme | Geçti |
| Docker, Alpine 3.21 | 1/1 · yaşam döngüsü ve sunucu aktarımı | Hydrogen incelemesi · son Linux derlemesi | Geçti |
| Windows GNU | 220/220 birim | 06.37 · önceki derleme | Geçti |
| Linux, WSL Ubuntu | 229/229 birim | 06.37 · önceki derleme | Geçti |
| Docker, Alpine 3.21 | 1/1 · kurulum, komut, bağlı dizin, çökme, kurtarma, durdurma, aktarım | 06.37 · önceki derleme | Geçti |
| Go ↔ Rust HTTP ve WS | 117/117 karşılaştırma | 05.12 · önceki oturum | Önceki sürümde geçti |
| Go ↔ Rust HTTPS, WSS ve RustFS | 117/117 karşılaştırma, sıfır fark | 05.12 · önceki oturum | Önceki sürümde geçti |
| Panel 2.0.0 ve MariaDB 11.4 | Yapılandırma, sync, yeniden kurulum, SFTP eşleşti | 05.12 · önceki oturum | Önceki sürümde geçti |
| Go → Rust ve Rust → Go aktarım | Hatalı SHA-256 reddi, temizlik ve geçerli aktarım | 05.12 · 117 kontrolün içinde | Önceki sürümde geçti |
| Pebble ACME | 4/4 · iki ikili × iki port koşulu, sertifika ve önbellek | 04.42 · önceki oturum | Önceki sürümde geçti |
| Canlı AWS S3 ve Let's Encrypt | Kayıt yok | Ayrı sağlayıcı senaryoları | İhtiyaç varsa planla |

**Önceki sayım ve ikili özetleri** · 06.37’de 230 test, ikinci doğrulamada 8 test (231–238), üçüncü doğrulamada 12 test (239–250), dördüncü doğrulamada 43 test (251–293), beşinci doğrulamada ise 3 gerçek çekirdek testi (294–296) eklendi; toplam Rust envanteri 296 testtir. Aynı testin iki platformda veya cgroup v1/v2 altında çalışması ayrı senaryo sayılmaz. 5. doğrulamada kullanılan final ikili SHA-256 özetleri: Go `1.26.9` `194f95e8ab4e117b45a9c3f18c1e28e4d6e71d81159ec38e90fbe4e03f2d9ccf`, Rust debug `ccfc699833a402ea0cf4df5299332ad99d23da5d54abde0ac5b2ecd46ef962f1`. Bu turda Windows, ACME (Pebble) veya canlı AWS tekrarı yapılmadı. İlk 32 bulguda 32/32 `Testli` durumu genel üretim eşdeğerliği anlamına gelmez.

Tarihsel Go referansı test rehberinde `b78a448` olarak belirtilmişti; yukarıdaki 04.42/05.12 satırları önceki oturuma ait tarihsel kayıtlardır.

## S3 için hangi test neyi kanıtlıyor?

| Katman | Kanıt | Ne zaman tekrarlanır? |
|---|---|---|
| Rust yerel HTTP testi | 152 · iki parçanın boyu ve ETag, 503 sonrası tekrar, 403 ve 204 için tek istek. 150 · URL üzerinden geri yükleme. | İstemci, durum kodları, zaman aşımı veya akış değiştiğinde ilgili testi seç. Tam Cargo paketi de bunları otomatik çalıştırır. |
| Yerel Panel ve depolama taklidi | [compare_daemons.py](compare_daemons.py) · iki parçanın toplam boyu ve geri yüklenen içerik | Panel sözleşmesi, yedek rotaları veya bildirimler değiştiğinde. |
| RustFS ve imzalı bağlantılar | [compare_s3.py](compare_s3.py) · SigV4, 5 MiB parça sınırı, iki ETag, nesne boyu ve geri yükleme; 5. doğrulamada final Go `1.26.9` ve Rust debug ikilileriyle ikili başına 117 kontrol, sıfır fark. | Arşiv üretimi, yükleme, geri yükleme veya imzalı istek davranışı değiştiğinde sürüm adayı için bir kez. |
| AWS | Gerçek IAM, bölge, servis politikası ve ağ davranışı ölçülmedi. | AWS hedefleniyorsa ayrı bir ortamda. RustFS başarısını geçersiz kılmaz. |

**Tekrarı önleme** · `compare_s3.py`, `compare_daemons.compare(..., tls=True, storage=...)` çağırır. Aynı ikililer için HTTPS kapsamı zaten çalışır. Yerel taklit ile RustFS arasındaki fark özellikle araştırılmıyorsa ayrıca `compare_daemons.py --tls` çalıştırmaya gerek yok. Düz HTTP, resmî Panel ve Pebble ayrı senaryolardır. Yalnızca belge değişikliğinde bu paketleri tekrarlama.

## 32 bulgu

Numaralar ilk denetim listesini izler. Kanıt numaraları [tarihli test listesine](#test-kayıtları) karşılık gelir.

| Durum | Bulgu sayısı | Yorum |
|---|---:|---|
| Testli | 32 | İlk 32 bulgunun tamamı için ilgili davranışı doğrulayan yerel/çekirdek testi geçti; genel üretim eşdeğerliği anlamına gelmez. |
| Kısmi | 0 | İlk 32 bulguda açık kalan kısmi madde yok. |

### Dosya sistemi, güvenlik ve parser

| No | Beklenen Go davranışı | Rust durumu ve kanıt | Kalan kontrol veya iş |
|---:|---|---|---|
| 1 | Kök dizine bağlı güvenli dosya işlemleri | Testli · 13, 173, 180, 181, 239–242, 292, 293 | Linux `stat`, `lstat` ve `opendir` sabitlenmiş `dirfd` üzerine alındı; zorunlu çift mod (`openat2` ve `openat`) altında eşzamanlı üst dizin değiştirme yarış testleri (`sftp_race`) 5 ek tekrarda daha geçti. Final Windows GNU koşusunda 13 ve 181 geçti (292–293 Linux’a özgü). |
| 2 | Symlink hedefini koruma, kırık bağlantıyı silme | Testli · 177, 204, 217, 220 | Linux sonuçları. Windows bağlantı izinleri ayrı. |
| 3 | FIFO açıldığında kilitlenmeme | Testli · 178 | Gerçek SSH ve HTTP üzerinden zaman sınırlı istek eklenebilir. |
| 4 | WS joker yetkiyle admin olaylarına erişememe | Testli · 136, 137 | Açık admin iznini ayrı tut. |
| 5 | SSRF filtreleri, NAT64, CGNAT ve özel IP aralıkları | Testli · 98, 99, 103–105 | DNS ve ağ politikası değişirse tekrar kontrol et. |
| 6 | Registry alan adı ve yol sınırları | Testli · 17, 18, 34 | Özel registry ile gerçek çekme ayrıca doğrulanabilir. |
| 7 | SFTP kullanıcı ve sunucu kapsamlı bağlantı iptali | Testli · 214, 224, 231, 232 | Yerel SSH bağlantısında yeni kanal reddedildi, diğer sunucu etkilenmedi. Bekleyen parola girişi iptal edildi. Açık anahtar ayrı senaryo. |
| 8 | Yazılan dosyalarda doğru UID ve GID | Testli · 74, 147, 217, 245–249, 286–291 | Root (UID 12345 / GID 12346) ve rootless (`tests/rootless.rs`, 6 entegrasyon testi) ortamlarda HTTP, SFTP, parser, korumalı yedek geri yükleme, aktarım ve genel yapılandırma doğrulandı. |
| 9 | Kota, negatif limit, kısmi yazım, temizlik | Testli · 97, 148, 149, 167, 169, 179, 183, 216 | Eşzamanlı yazım, sabit bağlantılar ve gerçek disk doluluğu için yük testi kaldı. |
| 10 | Yedek ve aktarımda Egg korumalı içeriği saklama | Testli · 145, 148, 174, 199 | Yeni geri yükleme kodunu sonraki RustFS ve çift yönlü aktarım koşusuna dahil et. |
| 11 | Arşiv türleri, içerikten tanıma, izin ve tarih | Testli · 145, 147, 169–171, 271–278 | ZIP (Unix sembolik bağlantıları, izin ve tarih), TAR, gzip, bzip2, xz, zstd, RAR, 7z, tar.lz4 ve tar.br açma ile güvenlik/kota testleri geçti. Şifreli ve solid RAR arşivleri desteklenmiyor; Windows sembolik bağlantıları ayrı. |
| 12 | Eksik yapısal Egg dosyalarını oluşturma | Testli · 74, 75 | Gerçek Egg ile ilk başlatma ayrıca ölçülebilir. |
| 13 | INI bölüm adında çift köşeli parantezi önleme | Testli · 68 | Diğer parser kapsamı aşağıda. |

### Docker, güç ve yedekleme

| No | Beklenen Go davranışı | Rust durumu ve kanıt | Kalan kontrol veya iş |
|---:|---|---|---|
| 14 | Cgroup v1/v2 CPU burst uygulama ve sıfırlama | Testli · 32, 251–264, 280, 294 | QEMU TCG Ubuntu Linux `6.8.0-151-generic` `x86_64` misafirinde gerçek cgroup v1 ve v2 üzerinde `kernel_burst::kernel_burst_reset` (294) ve Go `TestWingsKernelParity` geçti: aktif `80000` burst varken `40000` kotayı çekirdek `EINVAL` ile reddetti; `80000` → `0` sıfırlaması sonrası kota `40000`’a düşürülüp `20000` burst yeniden uygulandı ([kernel/README.md](kernel/README.md)). CPU yük kıyaslaması yapılmadı. |
| 15 | Docker akış kopmasında yeniden bağlanma | Testli · 33, 284, 285 | Yerel Docker API taklidi (`tests/reattach.rs`) ile akış kopmasında yeniden bağlanma, 3 deneme sonrası güvenli sonlandırma ve konteyner durmuşsa çevrimdışı işaretleme doğrulandı. |
| 16 | Bilinçli stop sonrasında sahte çökme üretmeme | Testli · 26, 94, 190 | Gerçek stop ve durum sırası kapsanıyor. |
| 17 | PowerLock altında stop, hazırlık, başlatma ve crash kurtarma | Testli · 26, 189, 192, 196 | Aynı anda birden çok güç isteği için yük testi kaldı. |
| 18 | Çökme kurtarılırken olay akışının devamı | Testli · 26, 189, 233 | Yeniden başlatma hazırlığı bekletilirken imaj indirme olayı aboneye ulaştı. Gerçek ağ gecikmesi ölçülmedi. |
| 19 | Konsol satırını 64 KiB ile sınırlama | Testli · 35, 36, 185, 229 | Uzun süreli bellek profili ayrı. |
| 20 | Installer CPU, RAM, PID, günlük ve burst sınırları | Testli · 26, 184, 186, 250, 279, 280, 295, 296 | Gerçek cgroup v1 ve v2 QEMU misafirinde `kernel_installer::kernel_installer_burst` (295), `server::installer::tests::kernel_installer_pid_lookup` (296) ve `cpuBurstMicroseconds` ile `writeBurstFile` yardımcılarını doğrudan çağıran Go `TestWingsKernelParity` geçti ([kernel/README.md](kernel/README.md)). `50%` → `100000`, `enabled=true` ve `percent=0` iken kota pozitifse önceki burst `0`’a temizleniyor, `enabled=false` veya `cpu_quota<=0` iken değiştirilmiyor, `150%` → `200000` kırpılıyor ve yalnızca Rust tarafındaki sahte Unix soketi Docker `inspect` ile gerçek misafir PID’i okunup `50000` yazılıyor. Ayrı gerçek Docker `installer_limits` (2/2, burst devre dışı) ve WSL yardımcısı geçti, CPU yük kıyaslaması yapılmadı. |
| 21 | Panel zaman aşımından bağımsız S3 ve aktarım | Testli · 152, 199, 234–236 | S3 2 saat. Aktarımda 5 dakikalık başlık süresi HTTP istemcisi yükleme akışının sonuna ulaştığında başlıyor. Yavaş yükleme, yavaş yanıt gövdesi ve iptal kısa sürelerle sınandı. |
| 22 | Büyük HTTP, S3 ve aktarım gövdelerini akışla taşıma | Testli · 92, 97, 103, 110, 119, 150, 152, 199, 281–283 | Önceki Linux `--ignored` koşusunda 3 izole `large_io` ölçümü geçti (HTTP 48 MiB: tepe RSS 33.35 MiB, geçici disk 0; yerel taklit S3 36.03 MiB: tepe RSS 28.00 MiB, geçici disk 36.03 MiB; aktarım 36.00 MiB: tepe RSS 31.85 MiB, geçici disk 0; bitiş geçici disk tümünde 0). Geçici dizin örneklemesi, süreç `VmHWM` ve yerel Panel taklidi kullanıldı; RustFS veya AWS tekrarı yapılmadı. |

### Ağ, yaşam döngüsü, SFTP ve aktivite

| No | Beklenen Go davranışı | Rust durumu ve kanıt | Kalan kontrol veya iş |
|---:|---|---|---|
| 23 | Bağlantı limiti, header, idle ve giriş süreleri | Testli · 116, 120, 121, 123, 125, 202, 221, 223, 265–270 | Varsayılan 120 sn keep-alive boşta kalma ve 10 sn istek başlığı süre sınırları (testlerde kısaltılmış sürelerle) düz HTTP, TLS, ikinci istek başlığı, akışlı yükleme, duraklatılmış yanıt gövdesi, WS yükseltme ve HTTP/2 için doğrulandı. |
| 24 | WS yedek tamamlanma olayında UUID | Testli · 57, 137 | Başlık ve yetki kontrolü kapsanıyor. |
| 25 | Uzun güç işleminde WS mesajlarının akması | Testli · 237 | Gerçek WebSocket üzerinde bekleyen start sırasında konsol, yeni token ve kill işlendi. Güç işlemini bellekteki test sunucusu yürüttü. |
| 26 | Silmede oturumları kapatma ve doğru olay sırası | Testli · 91, 138, 139, 26, 238 | Önbelleksiz silmede yerel Docker API taklidi 500 döndürünce kayıt ve dosya korundu. İkinci denemede 204 ile temizlik tamamlandı. |
| 27 | Askıya alınan sunucuyu durdurma, WS ve SFTP iptali | Testli · 95, 195 | Taklit ortam ve kayıtlı oturumlar kullanıldı. |
| 28 | Go PKCS#8 ve OpenSSH host anahtarı | Testli · 209 | Geçişte anahtar parmak izi korunmalı. |
| 29 | Yalnızca file.create izniyle yeni dosya açabilme | Testli · 206, 207, 212 | Mevcut dosyanın korunması ve salt okunur durum dahil. |
| 30 | Dizin denylist ve bağlantı üzerinden erişimi engelleme | Testli · 204, 208, 215, 216, 220 | Gerçek alt kullanıcıyla SSH testi kaldı. |
| 31 | Güç, konsol komutu ve yükleme aktivitesi | Testli · 142, 22, 96, 243, 244 | Gerçek WS, HTTP, SQLite, Panel taklidi ve `MockProcessEnv` ile güç, komut ve yükleme olayları 10 ardışık koşuda doğrulandı. |
| 32 | SFTP dakika birleştirme, bozuk kaydı ayırma ve budama | Testli · 2, 3, 7, 22–25, 62 | Gerçek Panel’de toplu teslimat ve kesinti sonrası kuyruk kontrolü kaldı. |

## İlk 32 madde dışındaki kapsam

| Alan | Mevcut kanıt | Açık kalan |
|---|---|---|
| CLI, yapılandırma, sistem | 4–6, 8–21, 114, 124, 125, 227, 230 · kısmi JSON, günlük, saat dilimi, proxy, mimari, kapanış | Süreç düzeyinde SIGHUP, kapatma süresi, dosya modu ve paralel açılışta hata kurtarma |
| Panel, HTTP ve JWT | 58–63, 106–118, 122–135 · kimlik, tekrar kullanma, sıfır tolerans, dosya uçları, hata durumları | İlk denetimde 31 yol ve 38 yöntem-yol çifti bildirilmiş. Tam başarı ve hata tablosu henüz çıkarılmadı. |
| WebSocket ve olaylar | 53–57, 137–141 · konsol yoğunluğu, yaşam döngüsü, JWT iptali | Origin, tekrar kimlik doğrulama ve yavaş istemcide yazma sınırı |
| Docker ağı, kaynaklar ve mount | 27–52, 90, 93 · portlar, kaynak hesapları, süre, bağlama yolları | Docker testi network_mode=none kullanıyor. Köprü ağı, özel mount, uzak Docker TLS ve API pazarlığı için gerçek ortam gerekli. use_performant_inspect ayarının Go ve Rust’ta etkisi ayrıca incelenmeli. |
| Egg parser, MIME, ignore | 64–89, 168, 172, 175, 176, 182 · XML seçicileri, properties, YAML anahtarları, içerik tanıma | Gerçek Egg dosyalarını iki kez işleyerek Go çıktısıyla karşılaştır. |
| SFTP protokolü | 202–222 · protokol, dizin, sayfalama, olay, handshake, Panel kimliği | Gerçek açık anahtar girişi ve exec/shell reddi. Parolalı oturum iptali 231–232 ile sınandı. |
| TLS ve ACME | 128, 129 ve önceki Pebble 4/4 | HTTP-01 ve TLS-ALPN-01 seçenekleri ayrı doğrulandı. Eşzamanlı davranış kanıtlanmadı. |
| Profilleme | 1 ve önceki pprof/trace karşılaştırması | Rust toplu sayaçları Go GC, goroutine yığınları ve zamanlayıcı olaylarıyla aynı ayrıntıyı sunmuyor. |
| Üretim koşulları | Alpine testi ve yerel servisler | Minecraft, FiveM, CS2, eşzamanlı kullanıcılar, ağ kesintisi, disk doluluğu, 24–72 saat dayanıklılık testi |

## Önerilen çalışma sırası

1. **Tekrarlanmayan paketler (gerekirse)** · 5. doğrulamada #14, #20 ve Go/RustFS/Panel karşılaştırmaları tamamlandı; ancak Windows GNU, ACME (Pebble) ve canlı AWS tekrarı yapılmadı. Hedeflenen platform veya TLS/sağlayıcı değişikliği varsa bu paketleri ayrı çalıştır.
2. **CPU yük kıyaslaması ve ek kapsam** · Gerçek CPU yük kıyaslamasını (benchmark), şifreli/solid RAR sınırlamalarını, Windows sembolik bağlantılarını, gerçek ağ ve disk doluluğunu, aktivite teslimatını, canlı AWS S3’ü (gerekirse) ve 24–72 saat oyun/dayanıklılık senaryolarını ayrı takip et. İlk 32 bulguda 32/32 `Testli` durumu genel üretim eşdeğerliği anlamına gelmez.

Yeni sonuçta eski başarıyı silmeden tarih, iki ikilinin SHA-256 özeti veya commit’i, komut, ortam, sonuç ve varsa farkı ekle. Aynı sürüm ve aynı senaryo için başarılı kayıt varsa önce onu kullan. Başarısız bir denemeyi yalnızca ilgili senaryo başarıyla tekrarlandıktan sonra kapat.


## Test kayıtları

### 17 Aralık 2026 · Beşinci doğrulama

Bu turda gerçek çekirdek cgroup v1/v2 doğrulaması için 3 yeni test (294–296) eklendi ve toplam Rust envanteri 296 teste çıktı. `enabled=true` ve `percent=0` durumunda kota pozitifse önceki burst değeri `0`’a temizlenecek, `enabled=false` veya `cpu_quota<=0` durumunda ise değiştirilmeyecek şekilde Go uyumu için Rust üretim kodu düzeltildi. Bu turda Windows, ACME (Pebble) veya canlı AWS tekrarı ve CPU yük kıyaslaması yapılmadı.

- **QEMU TCG Ubuntu Linux `6.8.0-151-generic` `x86_64` (cgroup v1 ve v2)** · Üç Rust çekirdek testi (294–296) ile ayrı Go `TestWingsKernelParity` hem cgroup v1 hem cgroup v2 altında geçti (yeniden üretim: [kernel/README.md](kernel/README.md)):
  - `kernel_burst::kernel_burst_reset` (294): Gerçek çekirdek aktif `80000` burst varken `40000` kotayı `EINVAL` (`os error 22`) ile reddetti; `80000` → `0` sıfırlaması sonrası kota `40000`’a düşürüldü ve `20000` burst yeniden uygulandı.
  - `kernel_installer::kernel_installer_burst` (295): `50%` → `100000` (`cpu_quota=200000`, `cpu_period=100000`), `enabled=true` ve `percent=0` iken kota pozitifse önceki burst `0`’a temizleniyor, `enabled=false` ve `cpu_quota<=0` (`cpu_quota=0`) ise mevcut değeri değiştirmiyor, `percent=150` → `200000` kırpıldı.
  - `server::installer::tests::kernel_installer_pid_lookup` (296): Yalnızca Rust tarafında kullanılan Unix soketi üzerinden sahte Docker `inspect` (`GET /containers/mock-installer-cid/json`) gerçek misafir PID’ini (`v1`: 112, `v2`: 109) döndürdü ve cgroup burst dosyasına `25%` karşılığı `50000` (`200000` → `50000`) yazıldı.
  - Go `TestWingsKernelParity`: Docker `inspect` kullanmadan doğrudan `cpuBurstMicroseconds` ve `writeBurstFile` yardımcılarını çağırarak hem cgroup v1 hem cgroup v2’de sıfırlama, kota düşürme/yeniden uygulama, pozitif kotada `percent=0` ile burst temizleme (`0`), `quota<=0` için `0` dönüşü ve `%150` kırpma (`200000`) adımlarını geçti.
- **Gerçek Docker `installer_limits` (ayrı koşu)** · 2/2 geçti (burst devre dışı; CPU yük kıyaslaması yok).
- **WSL seçili paket** · 268 lib geçti, 1 yoksayılan çekirdek testi, 1 filtrelenen `s3_part_upload`; 1 `installer_limits` yardımcısı geçti.
- **Go ↔ Rust ikili karşılaştırmaları** · Final Go `1.26.9` (`sha256: 194f95e8ab4e117b45a9c3f18c1e28e4d6e71d81159ec38e90fbe4e03f2d9ccf`) ve Rust debug (`sha256: ccfc699833a402ea0cf4df5299332ad99d23da5d54abde0ac5b2ecd46ef962f1`):
  - `compare_daemons.py` (HTTP/WS): ikili başına 117 kontrol, sıfır fark (`differences {}`).
  - `compare_s3.py` (HTTPS/WSS/RustFS): ikili başına 117 kontrol, sıfır fark (`differences {}`).
  - `compare_panel.py` (yerel resmî Panel + MariaDB): yapılandırma, sync, yeniden kurulum ve SFTP eşleşti.

| No | Windows | Linux | Test |
|---:|---|---|---|
| 294 | — | Geçti (QEMU v1/v2) | `kernel_burst::kernel_burst_reset` |
| 295 | — | Geçti (QEMU v1/v2) | `kernel_installer::kernel_installer_burst` |
| 296 | — | Geçti (QEMU v1/v2) | `server::installer::tests::kernel_installer_pid_lookup` |

### 17 Aralık 2026 · Dördüncü doğrulama (tarihsel)

Bu turda 43 yeni benzersiz test (251–293; 28 birim ve 15 entegrasyon) eklendi. Final Windows GNU koşusu tamamlandı (252 birim + 4 entegrasyon geçti, 28 yeni Windows geçişi, 0 hata, 1 hariç); Linux `sftp_race` her iki modda 5 ek tekrarda ve gerçek Docker `installer_limits` 2 testi tekrar koşusunda geçti. Yeni Go ikili veya RustFS karşılaştırması yapılmadı.

- **Linux (WSL Ubuntu)** · `cargo test --offline --locked --lib --tests --no-fail-fast -- --skip s3_part_upload` → 268 birim + 13 entegrasyon geçti (2 `activity_delivery`, 1 `installer_limits` yardımcısı, 2 `reattach`, 6 `rootless`, 2 `sftp_race`; `s3_part_upload` hariç). `sftp_race` zorunlu çift modda (`openat2` ve `openat`) 5 ek tekrarda daha geçti.
- **Yerel Docker `alpine:3.21` `installer_limits` (ek `--ignored`)** · 2/2 geçti ve tekrar koşusunda da geçti (`installer_container_applies_resource_pid_and_logging_limits` + `installer_executes_full_production_flow_and_cleans_up` tam installer betiği, burst devre dışı). Geçici dizin cgroup v1/v2 yardımcısı (`write_cgroup_cpu_burst_writes_v2_and_v1_files_in_tempdir`) geçti; ancak WSL ortamında devredilmiş yazılabilir cgroup bulunmadığı ve cgroup v1 mevcut olmadığı için gerçek çekirdek burst sınanmadı.
- **Linux `large_io` (`--ignored`, önceki Linux koşusu)** · 3/3 izole ölçüm geçti (`metrics.log`): HTTP (`large_io_http_upload`, 48.00 MiB, tepe RSS `VmHWM` 33.35 MiB, tepe geçici disk 0), yerel taklit çok parçalı S3 (`large_io_s3_multipart`, 36.03 MiB, tepe RSS `VmHWM` 28.00 MiB, tepe geçici disk 36.03 MiB), aktarım (`large_io_transfer_streaming`, 36.00 MiB, tepe RSS `VmHWM` 31.85 MiB, tepe geçici disk 0); tümünde bitiş geçici disk 0. Geçici dizin örneklemesi, süreç `VmHWM` ve yerel Panel taklidi kullanıldı; RustFS veya AWS tekrarı yapılmadı.
- **Windows GNU (final)** · `cargo test --locked --lib --tests --no-fail-fast -- --skip s3_part_upload` → 252 birim + 4 entegrasyon geçti (2 `activity_delivery`, 2 `reattach`; 0 hata, 1 hariç: `s3_part_upload`). Yeni birim testlerinin 26/28’i geçti (her iki ZIP testi 277–278 `#[cfg(unix)]` nedeniyle yalnızca Unix) ve 2/2 `reattach` geçti; toplam 28 yeni Windows geçişi.

| No | Windows | Linux | Test |
|---:|---|---|---|
| 251 | Geçti | Geçti | `environment::docker::tests::cgroup_burst_crlf_and_leading_slashes_handled` |
| 252 | Geçti | Geçti | `environment::docker::tests::cgroup_burst_path_traversal_rejected_before_fs_write` |
| 253 | Geçti | Geçti | `environment::docker::tests::cgroup_burst_reset_missing_burst_file_parent_returns_err` |
| 254 | Geçti | Geçti | `environment::docker::tests::cgroup_burst_reset_missing_proc_file_is_err_and_pid_helper_does_not_panic` |
| 255 | Geçti | Geçti | `environment::docker::tests::cgroup_burst_reset_non_positive_pid_is_noop` |
| 256 | Geçti | Geçti | `environment::docker::tests::cgroup_v1_burst_reset_writes_zero_to_cpu_cfs_burst_us` |
| 257 | Geçti | Geçti | `environment::docker::tests::cgroup_v1_does_not_match_cpuset_only_controller` |
| 258 | Geçti | Geçti | `environment::docker::tests::cgroup_v1_hybrid_proc_ignores_v2_line_and_matches_cpu_controller` |
| 259 | Geçti | Geçti | `environment::docker::tests::cgroup_v1_lowering_quota_reset_and_reapply_sequence` |
| 260 | Geçti | Geçti | `environment::docker::tests::cgroup_v1_root_cgroup_path_reset` |
| 261 | Geçti | Geçti | `environment::docker::tests::cgroup_v2_burst_reset_writes_zero_to_cpu_max_burst` |
| 262 | Geçti | Geçti | `environment::docker::tests::cgroup_v2_hybrid_proc_ignores_v1_line_and_matches_unified` |
| 263 | Geçti | Geçti | `environment::docker::tests::cgroup_v2_lowering_quota_reset_and_reapply_sequence` |
| 264 | Geçti | Geçti | `environment::docker::tests::cgroup_v2_root_cgroup_path_reset` |
| 265 | Geçti | Geçti | `router::tests::http1_paused_response_body_survives_idle_timeout` |
| 266 | Geçti | Geçti | `router::tests::http1_streaming_active_upload_survives_idle_and_header_timeouts` |
| 267 | Geçti | Geçti | `router::tests::http1_websocket_upgrade_survives_idle_timeout` |
| 268 | Geçti | Geçti | `router::tests::http2_connection_survives_idle_timeout` |
| 269 | Geçti | Geçti | `router::tests::plain_http1_keepalive_idle_and_second_request_header_timeouts` |
| 270 | Geçti | Geçti | `router::tests::tls_http1_keepalive_idle_and_second_request_header_timeouts` |
| 271 | Geçti | Geçti | `server::filesystem::tests::decompress_7z_positive` |
| 272 | Geçti | Geçti | `server::filesystem::tests::decompress_7z_rejects_traversal_unsafe_links_denylist_and_quota` |
| 273 | Geçti | Geçti | `server::filesystem::tests::decompress_rar_positive` |
| 274 | Geçti | Geçti | `server::filesystem::tests::decompress_rar_rejects_traversal_unsafe_links_denylist_and_quota` |
| 275 | Geçti | Geçti | `server::filesystem::tests::decompress_tar_lz4_and_tar_br_positive` |
| 276 | Geçti | Geçti | `server::filesystem::tests::decompress_tar_lz4_and_tar_br_reject_traversal_unsafe_links_denylist_and_quota` |
| 277 | — | Geçti | `server::filesystem::tests::decompress_zip_blocks_escaping_symlinks_and_respects_denylist` |
| 278 | — | Geçti | `server::filesystem::tests::decompress_zip_preserves_internal_symlinks_permissions_and_timestamps` |
| 279 | — | Geçti (Docker, burst devre dışı) | `installer_limits::installer_executes_full_production_flow_and_cleans_up` |
| 280 | — | Geçti | `installer_limits::write_cgroup_cpu_burst_writes_v2_and_v1_files_in_tempdir` |
| 281 | — | Geçti (`--ignored`) | `large_io::large_io_http_upload` |
| 282 | — | Geçti (`--ignored`) | `large_io::large_io_s3_multipart` |
| 283 | — | Geçti (`--ignored`) | `large_io::large_io_transfer_streaming` |
| 284 | Geçti | Geçti | `reattach::docker_stream_disconnect_marks_offline_when_container_already_stopped` |
| 285 | Geçti | Geçti | `reattach::docker_stream_disconnect_reconnects_and_terminates_after_exhausted_retries` |
| 286 | — | Geçti | `rootless::rootless_global_config_filesystem_and_restore_options` |
| 287 | — | Geçti | `rootless::rootless_http_filesystem_paths` |
| 288 | — | Geçti | `rootless::rootless_parser_config_rewrite` |
| 289 | — | Geçti | `rootless::rootless_protected_backup_restore` |
| 290 | — | Geçti | `rootless::rootless_sftp_handler_paths` |
| 291 | — | Geçti | `rootless::rootless_transfer_receive_and_extract` |
| 292 | — | Geçti | `sftp_race::sftp_parent_replace_race_forced_openat2_mode` |
| 293 | — | Geçti | `sftp_race::sftp_parent_replace_race_forced_openat_mode` |

### 17 Aralık 2026 · Üçüncü doğrulama

Bu turda 12 yeni benzersiz test (239–250) eklendi. Linux `stat`, `lstat` ve `opendir` iyileştirmeleri deterministik yol değişimiyle yalnızca otomatik modda sınandı; zorunlu çift mod ve eşzamanlı yarış testi yapılmadı. S3 (`s3_part_upload` / RustFS) ve Go ikili karşılaştırması bu turda tekrarlanmadı.

- **Linux (WSL Ubuntu)** · `cargo test --offline --locked --lib -- --skip s3_part_upload` → 240 geçti (4 yeni sabitlenmiş `dirfd` testi dahil, yalnızca otomatik mod).
- **Windows GNU** · `cargo test --offline --locked --lib --tests -- --skip s3_part_upload` → 226 birim + 2 `activity_delivery` testi geçti.
- **Linux `activity_delivery`** · 2/2 geçti, 10 ardışık koşu (gerçek WS, HTTP, SQLite, Panel taklidi ve `MockProcessEnv` süreci).
- **Linux root `ownership` (`--ignored`)** · 5/5 geçti (UID 12345 / GID 12346; rootless ortam sınanmadı).
- **Yerel Docker `alpine:3.21` `installer_limits` (`--ignored`)** · 1/1 geçti (SFTP birleştirme öncesi `builder` ve `inspect` ile CPU, RAM, PID ve günlük doğrulandı; burst ve tam installer çalıştırması yok).

| No | Windows | Linux | Test |
|---:|---|---|---|
| 239 | — | Geçti | `server::filesystem::tests::sftp_pinned_dirfd_survives_parent_replacement` |
| 240 | — | Geçti | `server::filesystem::tests::sftp_pinned_walk_allows_nested_dir_links_and_blocks_escapes_and_denylist` |
| 241 | — | Geçti | `sftp::tests::pinned_stat_lstat_and_opendir_block_parent_replacement_and_preserve_symlinks` |
| 242 | — | Geçti | `sftp::tests::pinned_nested_dir_links_allow_internal_and_block_denylist_and_escapes` |
| 243 | Geçti | Geçti | `activity_delivery::wings_backend_record_activity_persists_and_cron_delivers_power_command_and_upload_to_panel` |
| 244 | Geçti | Geçti | `activity_delivery::actual_ws_power_console_and_http_upload_emit_and_deliver_activity_without_docker` |
| 245 | — | Geçti (root) | `ownership::ownership_http_filesystem_paths` |
| 246 | — | Geçti (root) | `ownership::ownership_sftp_handler_paths` |
| 247 | — | Geçti (root) | `ownership::ownership_parser_config_rewrite` |
| 248 | — | Geçti (root) | `ownership::ownership_protected_backup_restore` |
| 249 | — | Geçti (root) | `ownership::ownership_transfer_receive_and_extract` |
| 250 | — | Geçti (Docker) | `installer_limits::installer_container_applies_resource_pid_and_logging_limits` |

### 17 Aralık 2026 · İkinci doğrulama

Beş ayrı Antigravity oturumunda `gemini-4-hydrogen-medium` kullanıldı. Öneriler ayrı kaynak kopyalarında incelendi, düzenlendi ve yerel testlerle kontrol edildi. Bu turda üretim kodundaki davranış değişikliği giden aktarımla sınırlı. Diğer dört bulgu için mevcut davranışı sınayan testler eklendi.

| No | Windows | Linux | Test |
|---:|---|---|---|
| 231 | Geçti | Geçti | `sftp::tests::scoped_cancellation_closes_matching_ssh_connection_only` |
| 232 | Geçti | Geçti | `sftp::tests::revocation_during_auth_prevents_acceptance` |
| 233 | Geçti | Geçti | `router::backend::tests::crash_restart_does_not_block_subsequent_environment_events` |
| 234 | Geçti | Geçti | `server::transfer::tests::transfer_delayed_headers_after_upload_fail` |
| 235 | Geçti | Geçti | `server::transfer::tests::transfer_slow_upload_and_response_body_do_not_use_header_deadline` |
| 236 | Geçti | Geçti | `server::transfer::tests::transfer_cancellation_interrupts_pending_response_body` |
| 237 | Geçti | Geçti | `router::websocket::tests::blocked_set_state_start_does_not_block_console_reauth_or_kill` |
| 238 | — | Geçti | `router::backend::tests::delete_server_uncached_calls_docker_delete_and_preserves_state_on_500_until_retry` |

**Hata yakalama kontrolü** · Geçici kopyalarda 231 ve 232 için iptal başka sunucuya yönlendirildi. 233 ve 237 için olay döngüsü bekletildi. 234 ve 235 için eski okuma zaman aşımı kısaltılarak geri kondu. 236 için iptal sinyali gönderilmedi. 238 için Docker hatası yok sayıldı. Sekiz test de ilgili değişiklikte başarısız oldu ve proje kodunda geçti.

**Kapsam** · Windows GNU test ikilisi ve Linux `cargo test --offline --locked --lib` koşusunda `--skip s3_part_upload` kullanıldı. 152 numaralı test önceki sonucu koruyor. RustFS, Panel ve ACME tekrar çalıştırılmadı. Linux’ta ayrıca `cargo test --offline --locked --test docker_lifecycle -- --ignored` geçti. 238 numaralı test için DOCKER_HOST ayarsızdı. Gerçek Docker silme hatası üretilmedi, geçici Unix soketi 500 ve 204 yanıtlarını verdi.

Test ikililerinin SHA-256 özetleri

- Windows GNU `b503a7e7efacad34dba0dd9dd8bf036ed0ab3120cfbcc0d04474a92a627c7555`
- Linux `983fb3edb1016aa1221c34d3e4656586ff26af157e6eea024ec20f65a95ab453`

### 17 Aralık 2026 · İlk kayıtlar

Son başarılı Cargo günlüklerinden çıkarılan test adları. Sıra numaraları bu tarihli kayıt için sabittir. **Geçti** ilgili günlükte `ok` bulunduğunu, **—** o çalıştırmada bu testin yer almadığını gösterir. Eski başarısız denemeler ve tekrarlar sayılmadı.

| Ortam | Birim | Docker | Hata | Kaynak |
|---|---:|---:|---:|---|
| Windows GNU | 220 | — | 0 | `wings-win2.log` |
| WSL Ubuntu | 229 | 1 | 0 | `wings-linux.log` |

### Go ve Rust karşılaştırmasının önceki kayıtları

17 Aralık’taki “Compare Go and Rust Wing features” oturumunun çıktı özeti. Bu çalıştırmalar aşağıdaki Rust testlerinden önce yapıldı. Saatler İstanbul saatine göre oturum yanıtlarının tamamlandığı yaklaşık saatlerdir.

| Saat | Çalıştırma | Önceki kayıttaki kanıt |
|---|---|---|
| 04.42 | Pebble · `exec-e7ee7760` | Go ve Rust için ayrı ayrı `HTTP port available issued and reused` ve `ALPN only issued and reused`. Çıkış 0. |
| 05.12 | HTTP · `exec-90981d93` | Önceki oturum özetinde 117 eşleşme. Ardından aynı komut zincirinin RustFS aşamasında `CreateBucket` 503 verdi. Zincirin çıkışı 1. |
| 05.12 | HTTPS + RustFS · `exec-60db1352` | Go ve Rust için ayrı ayrı `117 checks` ve `differences {}`. RustFS hazır olana kadar bekleme eklendikten sonraki başarılı tekrar. |
| 05.12 | Panel · `exec-60db1352` | İki ikili için `Panel OK`, ardından `Panel configuration, sync, reinstall and SFTP matched`. RustFS ve Panel zincirinin çıkışı 0. |

### Rust testleri · 06.37

| No | Windows | Linux | Test |
|---:|---|---|---|
| 1 | — | Geçti | `cmd::profiling::tests::block_profile_records_only_contended_locks` |
| 2 | Geçti | Geçti | `cmd::tests::activity_cron_bisects_poison_pill_and_filters_invalid_ips` |
| 3 | Geçti | Geçti | `cmd::tests::activity_cron_retains_rows_on_transient_500_error` |
| 4 | Geçti | Geçti | `cmd::tests::build_configure_request_url_validates_node_id` |
| 5 | Geçti | Geçti | `cmd::tests::diagnostics_report_respects_include_endpoints_and_reads_tail_logs` |
| 6 | Geçti | Geçti | `cmd::tests::reopenable_log_file_writes_literal_wings_log_and_creates_install_dir` |
| 7 | Geçti | Geçti | `cmd::tests::sftp_cron_merges_by_minute_keeps_earliest_timestamp_and_splits_at_500` |
| 8 | Geçti | Geçti | `cmd::tests::upload_to_hastebin_rejects_non_2xx_and_extracts_key` |
| 9 | Geçti | Geçti | `cmd::tests::write_panel_configuration_creates_and_partially_merges_existing_config` |
| 10 | Geçti | Geçti | `config::tests::apply_panel_configuration_json_preserves_omitted_fields` |
| 11 | Geçti | Geçti | `config::tests::ensure_data_directories_creates_all_dirs_and_passwd` |
| 12 | Geçti | Geçti | `config::tests::mount_flags_use_wings_names_and_accept_legacy_configs` |
| 13 | Geçti | Geçti | `config::tests::openat_mode_override_behavior` |
| 14 | Geçti | Geçti | `config::tests::overhead_multiplier_defaults_and_override` |
| 15 | Geçti | Geçti | `config::tests::panel_configuration_roundtrip` |
| 16 | Geçti | Geçti | `config::tests::parses_minimal_config_with_defaults` |
| 17 | Geçti | Geçti | `config::tests::registry_credentials_matching` |
| 18 | Geçti | Geçti | `config::tests::registry_reference_normalizes_docker_hub_and_bare_orgs` |
| 19 | Geçti | Geçti | `config::tests::timezone_sanitization_validation_and_timedatectl_parsing` |
| 20 | Geçti | Geçti | `config::tests::token_indirection_file_and_remote_rejection` |
| 21 | Geçti | Geçti | `config::tests::write_to_disk_does_not_persist_debug_via_flag` |
| 22 | Geçti | Geçti | `database::tests::insert_fetch_and_delete_activities` |
| 23 | Geçti | Geçti | `database::tests::prune_server_activity_removes_oldest` |
| 24 | Geçti | Geçti | `database::tests::splits_sftp_and_non_sftp_and_normalizes_null_metadata` |
| 25 | Geçti | Geçti | `database::tests::water_filling_global_prune_preserves_quiet_servers` |
| 26 | — | Geçti | `docker_lifecycle` |
| 27 | Geçti | Geçti | `environment::allocations::tests::bindings_skips_invalid_ports_and_creates_tcp_udp` |
| 28 | Geçti | Geçti | `environment::allocations::tests::docker_bindings_ispn_handles_repeated_loopback_port` |
| 29 | Geçti | Geçti | `environment::allocations::tests::docker_bindings_replaces_loopback_address` |
| 30 | Geçti | Geçti | `environment::docker::tests::collect_log_chunks_reassembles_split_lines` |
| 31 | Geçti | Geçti | `environment::docker::tests::container_config_and_host_config_mapping` |
| 32 | Geçti | Geçti | `environment::docker::tests::cpu_burst_math_and_cgroup_path_resolution` |
| 33 | Geçti | Geçti | `environment::docker::tests::reattach_retries_up_to_three_times_then_terminates` |
| 34 | Geçti | Geçti | `environment::docker::tests::registry_auth_boundary_and_specificity_matching` |
| 35 | Geçti | Geçti | `environment::docker::tests::scan_console_bytes_caps_at_64kib_replaces_space_cr_and_skips_empty` |
| 36 | Geçti | Geçti | `environment::docker::tests::scan_console_bytes_splits_lines_across_chunks` |
| 37 | Geçti | Geçti | `environment::docker::tests::send_command_writes_and_respects_timeout` |
| 38 | Geçti | Geçti | `environment::docker::tests::split_image_ref_defaults_untagged_to_latest_and_strips_single_tilde` |
| 39 | Geçti | Geçti | `environment::docker::tests::state_transitions_and_atomic_cas_emit_events` |
| 40 | Geçti | Geçti | `environment::docker::tests::validate_command_and_signal_normalization` |
| 41 | Geçti | Geçti | `environment::docker::tests::wait_for_stop_shared_deadline_does_not_double_timeout` |
| 42 | Geçti | Geçti | `environment::settings::tests::limits_conversions_and_container_resources` |
| 43 | Geçti | Geçti | `environment::settings::tests::overhead_default_tiers_and_override` |
| 44 | Geçti | Geçti | `environment::settings::tests::variable_stringification_handles_panel_types` |
| 45 | Geçti | Geçti | `environment::stats::tests::cpu_absolute_calculates_and_rounds_to_three_decimals` |
| 46 | Geçti | Geçti | `environment::stats::tests::cpu_absolute_falls_back_to_percpu_and_handles_zero_deltas` |
| 47 | Geçti | Geçti | `environment::stats::tests::memory_from_json_handles_sparse_cgroup_fields` |
| 48 | Geçti | Geçti | `environment::stats::tests::memory_returns_usage_when_inactive_exceeds_or_missing` |
| 49 | Geçti | Geçti | `environment::stats::tests::memory_subtracts_inactive_file_cgroup_v2` |
| 50 | Geçti | Geçti | `environment::stats::tests::memory_subtracts_total_inactive_file_cgroup_v1` |
| 51 | Geçti | Geçti | `environment::stats::tests::parse_container_stats_aggregates_networks` |
| 52 | Geçti | Geçti | `environment::stats::tests::stats_uptime_delta_handles_frame_one_and_zero_preread` |
| 53 | Geçti | Geçti | `events::tests::broadcasts_server_events` |
| 54 | Geçti | Geçti | `events::tests::broadcasts_to_multiple_subscribers` |
| 55 | Geçti | Geçti | `events::tests::console_flood_never_evicts_lifecycle_events` |
| 56 | Geçti | Geçti | `events::tests::normalizes_namespaced_topics` |
| 57 | Geçti | Geçti | `events::tests::serializes_backup_completed_event` |
| 58 | Geçti | Geçti | `panel::tests::endpoint_normalization` |
| 59 | Geçti | Geçti | `panel::tests::output_line_matcher_literal_and_regex` |
| 60 | Geçti | Geçti | `panel::tests::panel_client_enforces_response_size_cap_and_fallback_error_detail` |
| 61 | Geçti | Geçti | `panel::tests::panel_client_fetches_server_config_and_handles_401_without_retry` |
| 62 | Geçti | Geçti | `panel::tests::refused_error_detection_matches_400_413_422` |
| 63 | Geçti | Geçti | `panel::tests::sftp_auth_request_serializes_bytes_as_base64_strings` |
| 64 | Geçti | Geçti | `parser::tests::test_boolean_helper_accepts_t_and_f` |
| 65 | Geçti | Geçti | `parser::tests::test_configuration_file_keeps_replacements_with_numeric_match` |
| 66 | Geçti | Geçti | `parser::tests::test_configuration_file_without_required_keys_returns_error` |
| 67 | Geçti | Geçti | `parser::tests::test_file_text_parser_replaces_prefix_lines` |
| 68 | Geçti | Geçti | `parser::tests::test_ini_parser_sections_and_brackets` |
| 69 | Geçti | Geçti | `parser::tests::test_invalid_xml_match_path_returns_error` |
| 70 | Geçti | Geçti | `parser::tests::test_json_parser_wildcards_and_arrays` |
| 71 | Geçti | Geçti | `parser::tests::test_legacy_value_key_fallback` |
| 72 | Geçti | Geçti | `parser::tests::test_missing_configuration_key_keeps_placeholder` |
| 73 | Geçti | Geçti | `parser::tests::test_nested_xml_over_depth_limit_is_not_rewritten` |
| 74 | Geçti | Geçti | `parser::tests::test_parse_and_write_with_fs_enforces_disk_quota_and_creates_missing` |
| 75 | Geçti | Geçti | `parser::tests::test_parse_file_creates_missing_structured_and_skips_missing_file_parser` |
| 76 | Geçti | Geçti | `parser::tests::test_present_configuration_key_substitutes` |
| 77 | Geçti | Geçti | `parser::tests::test_properties_control_char_escaped_as_hex` |
| 78 | Geçti | Geçti | `parser::tests::test_properties_idempotent_no_double_escaping_and_continuations` |
| 79 | Geçti | Geçti | `parser::tests::test_properties_malformed_reference_is_kept` |
| 80 | Geçti | Geçti | `parser::tests::test_properties_reference_in_file_is_not_expanded` |
| 81 | Geçti | Geçti | `parser::tests::test_properties_reference_in_replacement_is_not_expanded` |
| 82 | Geçti | Geçti | `parser::tests::test_properties_utf8_is_escaped_and_header_comments_kept` |
| 83 | Geçti | Geçti | `parser::tests::test_replacement_accepts_numeric_keys` |
| 84 | Geçti | Geçti | `parser::tests::test_set_at_pathway` |
| 85 | Geçti | Geçti | `parser::tests::test_set_at_pathway_regex_on_missing_key` |
| 86 | Geçti | Geçti | `parser::tests::test_xml_creates_elements_and_attributes` |
| 87 | Geçti | Geçti | `parser::tests::test_xml_predicates_and_preserves_comments_cdata_pi_decl` |
| 88 | Geçti | Geçti | `parser::tests::test_yaml_non_string_mapping_keys` |
| 89 | Geçti | Geçti | `parser::tests::test_yaml_parser_yml_alias_and_replacement` |
| 90 | Geçti | Geçti | `router::backend::tests::container_mounts_include_server_data_and_machine_id_only_by_default` |
| 91 | Geçti | Geçti | `router::backend::tests::delete_server_emits_transfer_completed_before_deleted_and_cancels_sessions` |
| 92 | Geçti | Geçti | `router::backend::tests::incoming_transfer_stream_stages_commits_and_rolls_back_cleanly` |
| 93 | Geçti | Geçti | `router::backend::tests::server_mounts_resolves_missing_path_under_allowed_root_and_warns_on_disallowed` |
| 94 | Geçti | Geçti | `router::backend::tests::state_change_stopping_to_offline_does_not_trigger_crash_handler` |
| 95 | Geçti | Geçti | `router::backend::tests::sync_server_strict_validation_suspension_and_in_situ_update` |
| 96 | Geçti | Geçti | `router::backend::tests::wings_server_backend_crud_files_and_backup` |
| 97 | Geçti | Geçti | `router::backend::tests::write_file_from_stream_enforces_quota_and_allows_in_place_overwrite` |
| 98 | Geçti | Geçti | `router::downloader::tests::allowlist_normalizes_trailing_dots_whitespace_and_mapped_ipv6` |
| 99 | Geçti | Geçti | `router::downloader::tests::blocks_all_iana_special_purpose_and_nat64_ranges` |
| 100 | Geçti | Geçti | `router::downloader::tests::cancel_immediately_frees_download_slot` |
| 101 | Geçti | Geçti | `router::downloader::tests::disposition_uses_basename_and_decodes_utf8` |
| 102 | Geçti | Geçti | `router::downloader::tests::enforces_max_concurrent_downloads` |
| 103 | Geçti | Geçti | `router::downloader::tests::fetch_disallows_redirects_and_streams_to_writer` |
| 104 | Geçti | Geçti | `router::downloader::tests::private_destinations_require_matching_allowlist` |
| 105 | Geçti | Geçti | `router::downloader::tests::validates_urls_and_blocks_internal_ips` |
| 106 | Geçti | Geçti | `router::handlers::tests::canonical_uuid_rejects_non_canonical_formats` |
| 107 | Geçti | Geçti | `router::handlers::tests::logs_non_numeric_and_zero_size_default_to_100_and_backup_validates_ignore` |
| 108 | Geçti | Geçti | `router::handlers::tests::quote_content_disposition_escapes_quotes_and_control_chars` |
| 109 | Geçti | Geçti | `router::handlers::tests::transfer_ignores_unknown_multipart_fields` |
| 110 | Geçti | Geçti | `router::handlers::tests::write_file_rejects_missing_content_length_on_streaming_body` |
| 111 | Geçti | Geçti | `router::middleware::tests::constant_time_eq_compares_accurately` |
| 112 | Geçti | Geçti | `router::middleware::tests::cors_wildcard_applies_even_when_origin_header_absent` |
| 113 | Geçti | Geçti | `router::middleware::tests::empty_bearer_token_returns_403_not_401` |
| 114 | Geçti | Geçti | `router::middleware::tests::extract_client_ip_respects_trusted_proxies` |
| 115 | Geçti | Geçti | `router::middleware::tests::redacts_token_query_parameters` |
| 116 | Geçti | Geçti | `router::middleware::tests::unauthenticated_deadline_aborts_slow_requests_unless_cleared` |
| 117 | Geçti | Geçti | `router::tests::backup_and_transfer_endpoints_work` |
| 118 | Geçti | Geçti | `router::tests::bearer_auth_middleware_enforces_tokens` |
| 119 | Geçti | Geçti | `router::tests::cancelling_an_active_transfer_interrupts_body_read` |
| 120 | Geçti | Geçti | `router::tests::connection_limiter_bounds_and_releases_permits` |
| 121 | Geçti | Geçti | `router::tests::connection_limits_returns_positive_bounds` |
| 122 | Geçti | Geçti | `router::tests::file_endpoints_and_security_checks` |
| 123 | Geçti | Geçti | `router::tests::limit_stream_enforces_initial_header_timeout` |
| 124 | Geçti | Geçti | `router::tests::panel_updates_persist_rotate_and_preserve_local_settings` |
| 125 | Geçti | Geçti | `router::tests::plain_http_with_limit_acceptor_serves_and_shuts_down_gracefully` |
| 126 | Geçti | Geçti | `router::tests::server_lifecycle_power_and_commands` |
| 127 | Geçti | Geçti | `router::tests::signed_download_file_and_one_time_replay_protection` |
| 128 | Geçti | Geçti | `router::tests::tls_config_loader_validates_cert_and_key_paths` |
| 129 | Geçti | Geçti | `router::tests::tls_config_loads_a_real_certificate_and_key` |
| 130 | Geçti | Geçti | `router::tests::transfers_require_a_matching_checksum_and_active_cancellation` |
| 131 | Geçti | Geçti | `router::tokens::tests::denylist_blocks_revoked_user_tokens` |
| 132 | Geçti | Geçti | `router::tokens::tests::one_time_token_store_blocks_replay` |
| 133 | Geçti | Geçti | `router::tokens::tests::parse_token_enforces_zero_exp_leeway` |
| 134 | Geçti | Geçti | `router::tokens::tests::parses_and_verifies_websocket_jwt` |
| 135 | Geçti | Geçti | `router::tokens::tests::rejects_expired_and_wrong_secret_jwt` |
| 136 | Geçti | Geçti | `router::tokens::tests::wildcard_never_grants_admin_permissions` |
| 137 | Geçti | Geçti | `router::websocket::tests::backup_completed_has_uuid_suffix_and_wildcard_blocks_admin_events` |
| 138 | Geçti | Geçti | `router::websocket::tests::cancel_all_disconnects_open_websockets` |
| 139 | Geçti | Geçti | `router::websocket::tests::deleted_event_emits_null_and_closes_connection` |
| 140 | Geçti | Geçti | `router::websocket::tests::global_flood_limiter_throttles_invalid_json_and_revoked_jwt_emits_jwt_error` |
| 141 | Geçti | Geçti | `router::websocket::tests::unknown_server_ws_route_returns_404_before_upgrade` |
| 142 | Geçti | Geçti | `server::activity::tests::request_activity_builders_convert_to_db_rows` |
| 143 | Geçti | Geçti | `server::backup::tests::backup_generate_checksum_and_restore_roundtrip` |
| 144 | Geçti | Geçti | `server::backup::tests::backup_honors_compression_level_and_write_limit_and_cancellation` |
| 145 | Geçti | Geçti | `server::backup::tests::backup_preserves_egg_denylisted_files_and_mtime_across_create_and_restore` |
| 146 | Geçti | Geçti | `server::backup::tests::backup_rejects_invalid_and_uppercase_uuids_and_directories` |
| 147 | — | Geçti | `server::backup::tests::backup_sets_0600_mode_and_roundtrips_internal_symlinks_and_permissions` |
| 148 | Geçti | Geçti | `server::backup::tests::restore_accounts_for_protected_entries_and_rejects_growth_over_quota` |
| 149 | Geçti | Geçti | `server::backup::tests::restore_checks_write_ban_and_cancellation_before_truncating` |
| 150 | Geçti | Geçti | `server::backup::tests::restore_from_url_downloads_and_extracts` |
| 151 | Geçti | Geçti | `server::backup::tests::restore_rejects_traversal_and_escaping_symlinks` |
| 152 | Geçti | Geçti | `server::backup::tests::s3_part_upload_streams_from_disk_retries_5xx_and_rejects_204_and_4xx` |
| 153 | Geçti | Geçti | `server::configuration::tests::environment_variables_format_floats_and_ignore_non_primitives` |
| 154 | Geçti | Geçti | `server::configuration::tests::from_json_with_crash_default_seeds_from_global_when_absent` |
| 155 | Geçti | Geçti | `server::configuration::tests::startup_configuration_filters_null_done_matchers` |
| 156 | Geçti | Geçti | `server::console::tests::format_daemon_console_output_uses_custom_app_name` |
| 157 | Geçti | Geçti | `server::console::tests::ring_buffer_evicts_oldest_when_full` |
| 158 | Geçti | Geçti | `server::console::tests::ring_buffer_push_chunk_splits_lines` |
| 159 | Geçti | Geçti | `server::console::tests::strips_ansi_escape_codes` |
| 160 | Geçti | Geçti | `server::console::tests::throttle_blocks_after_limit_and_fires_strike_once_per_burst` |
| 161 | Geçti | Geçti | `server::console::tests::throttle_charges_per_kib_for_long_lines` |
| 162 | Geçti | Geçti | `server::console::tests::throttle_resets_cleanly` |
| 163 | Geçti | Geçti | `server::crash::tests::clean_exit_is_ignored_unless_configured` |
| 164 | Geçti | Geçti | `server::crash::tests::disabled_crash_detection_returns_disabled` |
| 165 | Geçti | Geçti | `server::crash::tests::enforces_crash_cooldown_timeout` |
| 166 | Geçti | Geçti | `server::crash::tests::per_server_override_takes_precedence_over_global_default` |
| 167 | Geçti | Geçti | `server::filesystem::tests::compress_enforces_quota_returns_tar_gzip_mime_and_cleans_up_on_over_limit` |
| 168 | Geçti | Geçti | `server::filesystem::tests::content_sniffed_mime_detects_extensionless_text_and_magic_binaries` |
| 169 | Geçti | Geçti | `server::filesystem::tests::decompress_blocks_zip_slip_and_enforces_quota_on_zip` |
| 170 | Geçti | Geçti | `server::filesystem::tests::decompress_single_file_gzip_uppercase_extensionless_and_rejects_lzip` |
| 171 | Geçti | Geçti | `server::filesystem::tests::decompress_tar_xz_bzip2_and_zstd` |
| 172 | Geçti | Geçti | `server::filesystem::tests::denylist_matches_resolved_paths_like_go` |
| 173 | — | Geçti | `server::filesystem::tests::external_directory_symlinks_block_writes_and_nested_directories` |
| 174 | Geçti | Geçti | `server::filesystem::tests::extract_archive_stream_keep_denylist_preserves_server_files` |
| 175 | Geçti | Geçti | `server::filesystem::tests::gitignore_matches_non_trailing_slash_dirs_and_char_classes` |
| 176 | Geçti | Geçti | `server::filesystem::tests::ignore_match_budget_tracks_base_and_per_file` |
| 177 | — | Geçti | `server::filesystem::tests::internal_symlink_does_not_bypass_denylist_and_delete_removes_link_only` |
| 178 | — | Geçti | `server::filesystem::tests::named_pipe_fifo_never_blocks_reads_or_writes` |
| 179 | Geçti | Geçti | `server::filesystem::tests::negative_disk_limit_forbids_all_writes_and_usage_never_underflows` |
| 180 | — | Geçti | `server::filesystem::tests::rename_syscall_rejects_destination_created_after_precheck` |
| 181 | Geçti | Geçti | `server::filesystem::tests::safe_path_blocks_traversal_null_bytes_and_overlong_paths` |
| 182 | Geçti | Geçti | `server::filesystem::tests::validate_ignore_enforces_limits` |
| 183 | Geçti | Geçti | `server::filesystem::tests::write_read_rename_no_overwrite_copy_collision_and_quota` |
| 184 | Geçti | Geçti | `server::installer::tests::build_installer_container_config_applies_resource_limits_log_config_and_dns` |
| 185 | Geçti | Geçti | `server::installer::tests::install_line_scanner_handles_split_chunks_crlf_and_64k_cap` |
| 186 | Geçti | Geçti | `server::installer::tests::installer_emits_started_notifies_before_unlock_and_completed` |
| 187 | Geçti | Geçti | `server::installer::tests::split_image_tag_defaults_untagged_to_latest` |
| 188 | Geçti | Geçti | `server::installer::tests::validate_install_details_requires_uuidv4` |
| 189 | Geçti | Geçti | `server::manager::tests::crash_handler_restarts_once_then_blocks_too_frequent` |
| 190 | Geçti | Geçti | `server::manager::tests::offline_transition_publishes_zeroed_stats_and_stop_on_offline_skips_stopping` |
| 191 | Geçti | Geçti | `server::manager::tests::protected_state_cancels_sftp_and_blocks_power_actions` |
| 192 | Geçti | Geçti | `server::manager::tests::restart_runs_stop_before_preflight_inside_power_lock_and_crash_runs_hook` |
| 193 | Geçti | Geçti | `server::manager::tests::server_lifecycle_startup_detection_and_power_actions` |
| 194 | Geçti | Geçti | `server::manager::tests::server_manager_crud_and_state_persistence` |
| 195 | Geçti | Geçti | `server::manager::tests::suspend_and_cleanup_cancel_ws_sftp_and_ctx_idempotently` |
| 196 | Geçti | Geçti | `server::power::tests::destroy_immediately_wakes_tasks_waiting_in_try_acquire_timeout` |
| 197 | Geçti | Geçti | `server::transfer::tests::format_bytes_and_progress_bar_match_go` |
| 198 | Geçti | Geçti | `server::transfer::tests::sha256_matches_nist_vector` |
| 199 | Geçti | Geçti | `server::transfer::tests::transfer_archive_and_send_preserves_denylist_and_extracts_on_destination` |
| 200 | Geçti | Geçti | `server::transfer::tests::transfer_cancellation_emits_canceled_and_stops_cleanly` |
| 201 | Geçti | Geçti | `server::transfer::tests::transfer_lifecycle_emits_rfc1123_logs_and_cancels` |
| 202 | Geçti | Geçti | `sftp::tests::configured_limits_raise_global_pending_cap_for_proxies` |
| 203 | Geçti | Geçti | `sftp::tests::connection_key_ipv4_mapped_and_ipv6_prefix` |
| 204 | — | Geçti | `sftp::tests::directory_alias_cannot_expose_protected_children` |
| 205 | Geçti | Geçti | `sftp::tests::event_logger_deduplicates_and_avoids_memory_leak_with_db` |
| 206 | Geçti | Geçti | `sftp::tests::exclusive_create_never_truncates_existing_files` |
| 207 | Geçti | Geçti | `sftp::tests::file_create_without_file_update_allows_new_files_only` |
| 208 | Geçti | Geçti | `sftp::tests::handler_enforces_permissions_and_dir_only_denylist_in_readdir` |
| 209 | Geçti | Geçti | `sftp::tests::host_key_generates_go_compatible_pkcs8_and_loads_both_formats` |
| 210 | Geçti | Geçti | `sftp::tests::mkdir_rmdir_nonempty_rename_and_event_names` |
| 211 | Geçti | Geçti | `sftp::tests::panel_sftp_auth_provider_uses_panel_client_and_distinguishes_401_vs_500` |
| 212 | Geçti | Geçti | `sftp::tests::read_only_returns_op_unsupported_on_all_mutations` |
| 213 | Geçti | Geçti | `sftp::tests::readdir_paginates_in_bounded_chunks` |
| 214 | Geçti | Geçti | `sftp::tests::revocation_tracks_scoped_and_inflight_auth_timestamps` |
| 215 | Geçti | Geçti | `sftp::tests::sandbox_blocks_path_traversal_and_denylist` |
| 216 | Geçti | Geçti | `sftp::tests::session_uses_live_egg_rules_and_shared_disk_quota` |
| 217 | — | Geçti | `sftp::tests::setstat_and_fsetstat_update_permissions_and_timestamps` |
| 218 | Geçti | Geçti | `sftp::tests::ssh_config_matches_go_algorithms_and_limits` |
| 219 | Geçti | Geçti | `sftp::tests::static_auth_provider_and_connection_counter` |
| 220 | — | Geçti | `sftp::tests::symlink_denylist_bypass_prevented_and_lstat_remove_act_on_link` |
| 221 | Geçti | Geçti | `sftp::tests::unauthenticated_tcp_connections_respect_handshake_timeout_and_pending_limit` |
| 222 | Geçti | Geçti | `sftp::tests::validates_sftp_usernames_and_truncates_log_values` |
| 223 | Geçti | Geçti | `system::tests::compute_connection_limits_matches_go_formula` |
| 224 | Geçti | Geçti | `system::tests::context_bag_cancels_and_retains_revocation_for_in_flight_handshakes` |
| 225 | Geçti | Geçti | `system::tests::first_not_empty_works` |
| 226 | Geçti | Geçti | `system::tests::format_bytes_and_progress_bar_match_go` |
| 227 | Geçti | Geçti | `system::tests::maps_rust_arch_to_go_arch` |
| 228 | Geçti | Geçti | `system::tests::once_flag_swaps_once` |
| 229 | Geçti | Geçti | `system::tests::scan_console_lines_fixes_minecraft_cr_caps_64k_and_skips_empty` |
| 230 | Geçti | Geçti | `system::tests::system_information_collects_host_fields` |

