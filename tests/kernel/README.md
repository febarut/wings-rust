# QEMU Gerçek Cgroup v1/v2 Çekirdek Yeniden Üretim Kılavuzu (Rust & Go)

Bu kılavuz, `wings` Rust ve Go CPU burst / cgroup uygulamalarının gerçek bir Linux çekirdeği (`6.8.0-151-generic`, Ubuntu `x86_64`) üzerinde QEMU içinde cgroup v1 ve cgroup v2 modlarında nasıl yeniden üretileceğini açıklar.

## Neden QEMU ve Gerçek Cgroup? (Sentetik Testlere Karşı)

- **Sentetik Docker inspect / birim testleri:** Container yapılandırması, sahte `/proc/<pid>/cgroup` metinleri veya geçici dizinler üzerinden mantığı doğrular; ancak Linux çekirdeğinin gerçek cgroupfs davranışını (ör. aktif burst değerinin altına kota düşürme yazmalarının çekirdek tarafından reddedilmesi, `cpu.max` / `cpu.max.burst` ile `cpu.cfs_quota_us` / `cpu.cfs_burst_us` dosya arayüzleri ve `/proc/self/cgroup` üyeliği) test edemez.
- **Gerçek çekirdek doğrulaması:** Tek kullanımlık QEMU sanal makinesinde `wings_mode=v1` ve `wings_mode=v2` parametreleriyle gerçek `cgroup` ve `cgroup2` bağlanarak hem Rust testleri (`kernel_burst_reset`, `kernel_installer_burst` ve zorunlu `kernel_installer_pid_lookup`) hem de zorunlu Go eşlik testi (`TestWingsKernelParity`) her test öncesinde taze olarak yeniden oluşturulan `/wings-test` cgroup grubunda doğrulanır.

## Güvenlik Uyarısı

- **`tests/kernel/init` dosyasını ASLA host sistemde çalıştırmayın.** Betik yalnızca PID 1 olarak (`/init`) çalışacak şekilde tasarlanmıştır; `/proc`, `/sys`, `/dev`, `/sys/fs/cgroup` bağlar, cgroup dosyalarına yazar ve sonunda `busybox poweroff -f` çağırır.
- Host üzerinde hiçbir dosya sistemi bağlamayın (`mount` yapmayın), `sudo` veya ayrıcalıklı (`privileged`) bayrak kullanmayın. Tüm işlemler geçici dizinler ve QEMU TCG emülasyonu içinde kullanıcı yetkisiyle çalışır.

## Ön Koşullar

Host üzerinde aşağıdaki araçların kurulu olduğu ve depo kök dizininde bulunulduğu varsayılır:
- `qemu-system-x86_64`
- `busybox-static` (`/bin/busybox`)
- `cpio`, `strip`, `python3`
- `cargo` (Rust toolchain)
- Go `1.26.9` (`go`)
- `KERNEL` ortam değişkeni: Ubuntu `x86_64` misafir çekirdeği yolu (ör. `export KERNEL=/boot/vmlinuz-6.8.0-151-generic`)

> **Not:** Kendi çekirdek ikilinizi kullanacaksanız `KERNEL` değişkenini güncelleyin. `tests/kernel/init` içinde `/kernel_go` ikilisi zorunlu olarak çalıştırıldığı için, Go kaynak deposunun geçici bir kopyasının oluşturulabilmesi amacıyla mevcut Go modül dizininin yolunu `GO_SRC_DIR` ile belirtin (ör. `export GO_SRC_DIR=/path/to/wings-go`).

## 1. Rust Test İkililerini Derleme ve JSON ile Çıkarma

Glob kullanmadan tam yürütülebilir dosya yollarını almak için `--message-format=json` çıktısını Python ile ayrıştırın:

```bash
WORK_DIR="$(mktemp -d)"
INITRD_DIR="$WORK_DIR/initramfs"
mkdir -p "$INITRD_DIR/bin" "$INITRD_DIR/lib/x86_64-linux-gnu" "$INITRD_DIR/lib64"

cargo test --locked --lib --test kernel_burst --test kernel_installer --no-run --message-format=json \
  | INITRD_DIR="$INITRD_DIR" python3 -c '
import json, os, shutil, sys
initrd = os.environ["INITRD_DIR"]
targets = {}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("reason") != "compiler-artifact":
        continue
    if not msg.get("profile", {}).get("test"):
        continue
    exe = msg.get("executable")
    if not exe:
        continue
    target = msg.get("target", {})
    name = target.get("name")
    kinds = target.get("kind", [])
    if name == "wings" and "lib" in kinds:
        targets["kernel_pid"] = exe
    elif name in ("kernel_burst", "kernel_installer"):
        targets[name] = exe
for out_name in ("kernel_burst", "kernel_installer", "kernel_pid"):
    src = targets[out_name]
    dst = os.path.join(initrd, out_name)
    shutil.copy2(src, dst)
    print(f"{out_name} <- {src}")
'
```

İkilileri küçültüp çalıştırılabilir yapın:

```bash
strip "$INITRD_DIR/kernel_burst" "$INITRD_DIR/kernel_installer" "$INITRD_DIR/kernel_pid"
chmod 0755 "$INITRD_DIR/kernel_burst" "$INITRD_DIR/kernel_installer" "$INITRD_DIR/kernel_pid"
```

## 2. Go Test İkilisini Geçici Kopyada Derleme

`tests/kernel/wings_kernel_test.go` dosyasını Go kaynağının geçici bir kopyasındaki `environment/docker` paketine ekleyip `/kernel_go` ikilisini derleyin:

```bash
GO_TMP="$WORK_DIR/go-src"
cp -a "$GO_SRC_DIR" "$GO_TMP"
cp tests/kernel/wings_kernel_test.go "$GO_TMP/environment/docker/"

(
  cd "$GO_TMP"
  go test -c -mod=readonly -ldflags=-s -o "$INITRD_DIR/kernel_go" ./environment/docker
)
chmod 0755 "$INITRD_DIR/kernel_go"
```

## 3. Initramfs Ağacını Tamamlama ve `newc` CPIO Oluşturma

Statik `busybox`, `tests/kernel/init` ve Ubuntu `x86_64` paylaşımlı kütüphanelerini (`libgcc_s.so.1`, `libc.so.6`, `libm.so.6` ve dinamik bağlayıcı) kopyalayın:

```bash
cp tests/kernel/init "$INITRD_DIR/init"
chmod 0755 "$INITRD_DIR/init"

cp /bin/busybox "$INITRD_DIR/bin/busybox"
chmod 0755 "$INITRD_DIR/bin/busybox"

cp /lib/x86_64-linux-gnu/libgcc_s.so.1 "$INITRD_DIR/lib/x86_64-linux-gnu/"
cp /lib/x86_64-linux-gnu/libc.so.6 "$INITRD_DIR/lib/x86_64-linux-gnu/"
cp /lib/x86_64-linux-gnu/libm.so.6 "$INITRD_DIR/lib/x86_64-linux-gnu/"
cp /lib64/ld-linux-x86-64.so.2 "$INITRD_DIR/lib64/"

INITRD="$WORK_DIR/initramfs.cpio"
(
  cd "$INITRD_DIR"
  find . -print0 | cpio --null -o --format=newc > "$INITRD"
)
```

## 4. QEMU ile cgroup v1 ve cgroup v2 Çalıştırma

Önce **cgroup v1** (`wings_mode=v1`), ardından **cgroup v2** (`wings_mode=v2`) ile çalıştırın:

```bash
qemu-system-x86_64 \
  -machine pc,accel=tcg \
  -cpu max \
  -smp 2 \
  -m 512M \
  -nodefaults \
  -no-reboot \
  -nographic \
  -serial stdio \
  -nic none \
  -kernel "$KERNEL" \
  -initrd "$INITRD" \
  -append "console=ttyS0 panic=1 rdinit=/init wings_mode=v1"
```

```bash
qemu-system-x86_64 \
  -machine pc,accel=tcg \
  -cpu max \
  -smp 2 \
  -m 512M \
  -nodefaults \
  -no-reboot \
  -nographic \
  -serial stdio \
  -nic none \
  -kernel "$KERNEL" \
  -initrd "$INITRD" \
  -append "console=ttyS0 panic=1 rdinit=/init wings_mode=v2"
```

## Beklenen Başarı Kriterleri

Her iki çalıştırmada da `tests/kernel/init` sırasıyla `/kernel_burst` (`kernel_burst_reset`), taze `/wings-test` grubuyla `/kernel_installer` (`kernel_installer_burst`), taze grup ve `200000` kota/burst ön ayarıyla zorunlu `/kernel_pid` (`kernel_installer_pid_lookup`) ve yine taze `/wings-test` grubuyla zorunlu `/kernel_go` (`TestWingsKernelParity`) testlerini çalıştırır; herhangi bir ikilinin eksikliği veya başarısızlığı `WINGS_KERNEL_FAIL` üretir. Seri konsol çıktısında aşağıdakilerin tümü görülmelidir:
- Rust testleri için (`kernel_burst_reset`, `kernel_installer_burst`, `kernel_installer_pid_lookup`): `running 1 test` ve `test result: ok. 1 passed; 0 failed;`
- Go testi için (`TestWingsKernelParity`): `--- PASS: TestWingsKernelParity`
- `tests/kernel/init` son satır çıktısı: `WINGS_KERNEL_PASS`

Temizlik için: `rm -rf "$WORK_DIR"`
