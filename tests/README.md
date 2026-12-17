# Go ve Rust Wings karşılaştırması

Test seçmeden önce [uyumluluk matrisini](UYUMLULUK.md) ve
[17 Aralık sonuçlarını](SONUCLAR-2026-12-17.md) kontrol edin.
RustFS senaryosu HTTPS karşılaştırmasını da çalıştırır.

## Rust birim testleri

Windows ve Linux üzerinde `cargo test --locked --all-targets` komutu birim
testlerini çalıştırır. Linux'ta yerel Docker ve `alpine:3.21` hazırsa
Docker testlerini çalıştırmak için yalnızca ilgili hedefleri seçin:
`cargo test --locked --test docker_lifecycle -- --include-ignored` ve
`cargo test --locked --test installer_limits -- --include-ignored`.
Linux çekirdek cgroup testleri yalıtılmış QEMU ortamı gerektirir; ayrıntılar
için [kernel/README.md](kernel/README.md) kılavuzuna bakın.

Windows GNU hedefinde `aws-lc-sys` bağlanırken `nanosleep64` hatası
alırsanız aynı MinGW kurulumunun derleyicisini ve `libwinpthread.a`
kütüphanesini kullanın. w64devkit'in `bin` dizini PATH üzerindeyken
yeni bir PowerShell oturumunda şu komutları çalıştırabilirsiniz.

```powershell
$devkit = Split-Path (Split-Path (Get-Command gcc.exe).Source)
$env:RUSTFLAGS = "-Lnative=$devkit/lib"
$env:CARGO_PROFILE_TEST_DEBUG = "0"
cargo test --locked --all-targets -j 5
```

## Linux üzerinde karşılaştırma

Linux üzerinde, Docker'a erişebilen normal bir kullanıcıyla çalıştırın.
Go ve Rust depolarının aynı üst dizinde olduğu varsayılıyor. Go sürümünü
`../wings/go.mod` dosyasına göre seçin. Karşılaştırmanın referansı
`b78a448` sürümüdür.

Test için Go 1.26, Python 3.10+, requests, PyYAML, websocket-client, OpenSSL,
OpenSSH sftp istemcisi ve sshpass gerekir. Docker, test kullanıcısının
geçici dizinlerini kapsayıcılara bağlayabilmelidir.

```sh
docker pull alpine:3.21
mkdir -p target
(cd ../wings && go build -mod=readonly -o ../wings-rust/target/wings-go .)
cargo build --locked
python3 tests/compare_daemons.py target/wings-go target/debug/wings
python3 tests/compare_daemons.py target/wings-go target/debug/wings --tls
cargo test --locked --test docker_lifecycle -- --include-ignored
cargo test --locked --test installer_limits -- --include-ignored
```

Her çalıştırma aynı sunucu kimliğiyle önce Go, sonra Rust sürecini kaynak olarak başlatır.
Aktarım aşamasında diğer sürüm ikinci bir yerel düğüm olarak çalışır.
İki düğüm Docker soketini paylaştığından test, hedef kapsayıcıyı oluşturmadan
önce durdurulmuş kaynak test kapsayıcısını kaldırır. Hatalı SHA-256 ile
gönderilen arşivin hedefte kalmadığını, ardından geçerli aktarımın tamamlandığını
ve hedef API'den okunan dosyanın kaynakla eşleştiğini doğrular.
Her süreç kendi geçici dizinlerini ve yerel bağlantı noktalarını kullanır.
Test sonunda süreçler kapatılır ve test kapsayıcıları kaldırılır.
Üretim yapılandırması veya gerçek Panel anahtarı gerekmez.

Başarılı bir karşılaştırma için komutun çıkış kodu sıfır olmalıdır.
`differences` çıktısındaki her çiftte ilk değer Go, ikinci değer Rust sonucudur.
Ölçülen CPU ve bellek gibi değişken değerlerde yalnızca alan adları karşılaştırılır.
## Profilleme

Linux'ta `--pprof --pprof-port 6060 --pprof-block-rate 1` ile yerel dinleyici
açılır. Karşılaştırma rastgele bir port kullanır. Test, profilleri
`go tool pprof` ile ve izleme çıktısını `go tool trace -d=parsed` ile okur.

| Uç nokta | Rust ölçümü |
| --- | --- |
| `profile` | Örneklenmiş işlemci çağrı yığınları |
| `heap`, `allocs` | Rust sistem ayırıcısında canlı ve toplam tahsis sayıları ile baytları |
| `goroutine` | Tokio'nun o anda izlediği canlı görev sayısı |
| `threadcreate` | Tokio tarafından başlatılan iş parçacıklarının toplamı |
| `block`, `mutex` | Güç işlemleri ile Docker konsolundaki aynı kilit beklemelerinin sayısı ve süresi |
| `trace` | Örnekleme iş parçacığının kaydettiği bellek ve canlı görev sayısı |

Bellek ve görev profilleri toplu sayaçlardır. Tek tek tahsislerin ve görevlerin
çağrı yığınlarını içermez. Rust'ta Go çöp toplama ve goroutine zamanlayıcı
olayları bulunmaz. Linux ikilisi, profil dinleyicisi kapalıyken de bellek
ve iş parçacığı sayaçlarını tutar.

Temel senaryoda Docker, HTTP, WebSocket ve SFTP bağlantıları gerçektir.
Panel ve S3 yükleme adreslerini yerel bir HTTP sunucusu sağlar.
TLS seçeneği geçici bir sertifikayı doğrular.

## Panel ve S3 entegrasyonu

Aşağıdaki testler ayrı çalışır. Her biri geçici kapsayıcılarını ve kendi
test verilerini oluşturur. S3 testi için Python ortamında boto3 gerekir.

```sh
python3 tests/compare_panel.py target/wings-go target/debug/wings
python3 tests/compare_s3.py target/wings-go target/debug/wings
```

Panel testi resmî Panel 2.0.0 ve MariaDB 11.4 ile doğrulandı. Yeni veritabanına
bir kullanıcı, düğüm ve sunucu kaydı ekler. Kurulumun Panel'e bildirildiğini
veritabanından kontrol eder ve kurulan dosyayı SFTP üzerinden okur.
S3 testi yerel Panel taklidiyle RustFS'e imzalı bağlantılar üzerinden iki parça
yükler. Dönen ETag değerleriyle yüklemeyi birleştirir, yedeği geri yükler
ve 6 MiB rastgele veriyi bayt bayt karşılaştırır. AWS hesabı kullanılmaz.

## ACME ve sertifika önbelleği

Go kaynakları değişmez. Geçici derlemelerde Go overlay ve Rust kaynak kopyası
üzerinden dizin adresi, yerel test kökü ve doğrulama portları ayarlanır.
Bu ikilileri üretime kurmayın. Aynı makinede 5001, 5002, 8053, 8055, 14000 ve
15000 portlarının boş olması gerekir.

```sh
work=$(mktemp -d)
go mod download github.com/letsencrypt/pebble/v2@v2.10.3
pebble="$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3"
python3 tests/build_pebble.py "$work" "$pebble"
python3 tests/compare_acme.py "$work" "$pebble"
```

Test yerel DNS ile `wings.test` alan adını yalnızca Pebble için çözer.
HTTP portunu açık ve kapalı tutarak iki senaryo çalıştırır. Her senaryoda
sertifika zincirini ve adı doğrular. Pebble kapatıldıktan sonra Wings'i yeniden
başlatıp aynı sertifikayı sunduğunu kontrol eder. Genel DNS ve canlı Let's
Encrypt ortamı bu testin dışındadır.
