# BondMux (Türkçe)

Go standart kütüphanesiyle yazılmış, sürücü gerektirmeyen TCP hat birleştirici. Bilgisayardaki 2 veya daha fazla internet bağlantısını (Wi-Fi + USB mobil veri, Wi-Fi + Ethernet, çift hat veya fiziksel hat + yerel SOCKS5 tüneli) yerel bir HTTP/HTTPS ve SOCKS5 proxy altında birleştirir.

English documentation: [../README.md](../README.md)

![BondMux Web UI](screenshot.png)

## Nasıl çalışır?

```text
Uygulama / Tarayıcı (HTTP :10881, SOCKS5 :10880)
                     |
              bondmux-client (Web Paneli :10882)
            +--------+--------+
   Fiziksel hat(lar)   İsteğe bağlı yerel SOCKS5 tünel(ler)i
   TLS 1.3 boruları    (Xray / Happ / SSH -D / RDPSafe-VPN)
            +--------+--------+
              bondmux-server (VPS TCP :10550)
                     |
                  İnternet
```

- Her hat için paralel TLS 1.3 tünelleri açar, veriyi 64 KB parçalar halinde hatlara dağıtır ve karşı tarafta sıraya dizer.
- `minRTT` tabanlı BDP akış kontrolü ve Linux tarafında `TCP_NOTSENT_LOWAT` + BBR kullanır; yavaş hat hızlı hattı kilitlemez.
- Kablo çıktığında veya hat koptuğunda yarım kalan parçaları çalışan diğer hatta aktarır; açık bağlantılar kesilmez.
- Windows (`IP_UNICAST_IF`), Linux (`SO_BINDTODEVICE`) ve macOS (`IP_BOUND_IF`) üzerinde doğrudan ağ kartı kilitleme destekler.
- TUN sürücüsü kurmaz ve işletim sistemi yönlendirme tablosunu değiştirmez (RDP/SSH bağlantısını kesmez).
- TLS 1.3 SPKI SHA-256 sertifika pin doğrulaması uygular ve sunucuda yerel/özel IP (SSRF) erişimini engeller.

---

## 1. Sunucu kurulumu (Linux VPS)

Genel IP adresine sahip bir Linux VPS ve güvenlik duvarında (hem sunucu hem bulut paneli security group) açık bir **TCP `10550`** portu gerekir:

```bash
# ufw kullanıyorsanız örnek
sudo ufw allow 10550/tcp
```

İhtiyacınıza göre **Seçenek A (Linux systemd)** veya **Seçenek B (Docker Compose)** ile kurun.

### Seçenek A: Tek komutla Linux systemd kurulumu (önerilen)

Doğrulanmış hazır ikili dosyayı indirir (veya kaynaktan derler), TCP BBR + 16 MB soket tamponlarını açar, yetkisiz `bondmux` sistem servisini kurar, `/etc/bondmux/server.json` (rastgele token + TLS 1.3 pin) dosyasını oluşturur ve istemci bağlantı linkini ekrana yazdırır:

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
./deploy/install.sh --from-release --public-host=SUNUCU_IP
```

> Kaynaktan derlemek isterseniz `--from-release` parametresini kaldırabilirsiniz. Farklı bir port kullanmak için `--listen=0.0.0.0:PORT` ekleyebilirsiniz (o portu güvenlik duvarında açmayı unutmayın).

Kurulum sonrası faydalı sunucu komutları:

```bash
# bondmux:// bağlantı adresini istediğiniz zaman tekrar yazdırmak için
sudo -u bondmux /usr/local/bin/bondmux-server -config /etc/bondmux/server.json -print-uri -public-host SUNUCU_IP

# Servis durumu ve canlı loglar
sudo systemctl status bondmux-server
sudo journalctl -u bondmux-server -f
```

### Seçenek B: Docker Compose

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
docker compose up -d
docker compose exec bondmux bondmux-server -config /data/server.json -print-uri -public-host SUNUCU_IP
```

Docker kullanırken ana Linux sunucuda TCP BBR açılması hız açısından önerilir:

```bash
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
```

Kurulum sonunda elinizde şu biçimde bir bağlantı adresi olur:

```text
bondmux://<TOKEN>@SUNUCU_IP:10550?pin=<SHA256_PIN>
```

---

## 2. İstemci kullanımı (Windows, Linux, macOS)

[Releases](https://github.com/covetedx/bondmux/releases) sayfasından işletim sisteminize uygun arşivi indirip `bondmux-client` dosyasını çıkarın veya kaynaktan derleyin:

```bash
go build -o bondmux-client ./cmd/bondmux-client
```

### Senaryo A: Standart Çoklu Hat Birleştirme (Web Paneli)

Bilgisayarda iki veya daha fazla doğrudan internet bağlantısı varsa (örneğin Wi-Fi + telefon USB paylaşımı veya Wi-Fi + Ethernet):

1. `bondmux-client` dosyasını parametresiz çalıştırın (Windows'ta `bondmux-client.exe` dosyasına çift tıklayın).
2. Tarayıcıda `http://127.0.0.1:10882/` Web Kontrol Paneli açılır.
3. Sunucudan aldığınız `bondmux://...` adresini **Server URI** kutusuna yapıştırın.
4. Hat seçimini belirleyin:
   - **Auto-detect adapters AÇIK (varsayılan):** aktif Wi-Fi, Ethernet ve USB mobil hatları otomatik algılar; telefon/kablo takıp çıkardığınızda canlı olarak günceller.
   - **Auto-detect adapters KAPALI:** sadece birleştirmek istediğiniz ağ kartlarını tek tek işaretleyebilirsiniz.
5. **Save** ile ayarları bağlanmadan `client.json` dosyasına kaydedebilir veya **Connect** ile kaydedip hemen bağlanabilirsiniz.
   - Bağlıyken herhangi bir ayarı değiştirirseniz **Apply & Reconnect** düğmesi çıkar; tek tıkla kaydedip yeniden bağlanabilirsiniz.
6. Tarayıcınızı, indirme yöneticinizi veya CLI araçlarınızı (`rclone`, `curl`, `yt-dlp` vb.) yerel proxy'ye yönlendirin:
   - HTTP / HTTPS proxy: `127.0.0.1:10881`
   - SOCKS5 proxy: `127.0.0.1:10880`
   - Windows'ta üst kısımdaki **System Proxy** anahtarıyla sistem proxy'si tek tıkla açılıp kapatılabilir (program kapanırken eski ayar otomatik geri yüklenir).

### Senaryo B: Hibrit Mod (Fiziksel Hat + Harici SOCKS5 Tüneli)

Hatlarınızdan biri harici bir yerel SOCKS5 tüneli üzerinden geçiyorsa — örneğin **Xray / V2Ray**, **Happ**, **SSH `-D`** veya **RDPSafe-VPN** — bunu doğrudan Wi-Fi / Ethernet hattınızla birleştirebilirsiniz:

1. Önce harici tünel programınızı başlatın ve yerel bir SOCKS5 portu dinlediğinden emin olun (örneğin `127.0.0.1:10808` veya `127.0.0.1:20802`).
2. BondMux Web Panelini (`http://127.0.0.1:10882/`) açın ve sunucu URI'niz kayıtlı değilse yapıştırın.
3. **External SOCKS5 links** bölümünde **+ Add SOCKS5** düğmesine tıklayıp doldurun:
   - **Name:** sağdaki durum kartında görünecek ad (ör. `Xray-Mobile` veya `SSH-Hat`).
   - **SOCKS5:** yerel proxy adresi (ör. `127.0.0.1:20802`). Yeşil **Listening** etiketi portun açık olduğunu, kırmızı **Port closed** ise tünel programının çalışmadığını gösterir.
   - **Optional server via tunnel:** tünel normal sunucu IP'nize ulaşabiliyorsa boş bırakın; tünel zaten `bondmux-server` ile aynı VPS içinde çıkıyorsa `127.0.0.1:10550` yazın.
4. Fiziksel ağ kartlarından biri yalnızca bu SOCKS5 tünelini taşıyorsa ve BondMux'un o karttan doğrudan da bağlanmasını istemiyorsanız **Auto-detect adapters** anahtarını **KAPATIN** ve yalnızca doğrudan çıkacak ağ kartını (ör. `Wi-Fi`) işaretleyin.
5. **Save** / **Connect** (veya bağlıyken **Apply & Reconnect**) ile uygulayın.
   - Her SOCKS5 satırındaki **Enabled** kutucuğuyla bir tüneli silmeden geçici olarak açıp kapatabilirsiniz.
   - Sağdaki durum panelinde her hat kendi kartında görünür; aktif boru sayısı, anlık Mbps, gecikme (RTT) ve varsa o hatta özel bağlantı hatası ayrı ayrı gösterilir.

### Komut satırı ve yapılandırma dosyası

```bash
# Aktif hatları otomatik algılayarak bağlan (Windows Sistem Proxy dahil)
bondmux-client -uri "bondmux://TOKEN@SUNUCU_IP:10550?pin=PIN" -auto -system-proxy

# Ağ kartlarını listele ve elle seç
./bondmux-client -list-interfaces
./bondmux-client -uri "bondmux://..." -legs "Wi-Fi,Ethernet" -pipes 4

# Kayıtlı client.json dosyasından doğrudan başlat
./bondmux-client -config client.json
```

Fiziksel hat + harici SOCKS5 hibrit örneği için [configs/client-socks5-hybrid.example.json](../configs/client-socks5-hybrid.example.json) dosyasına bakabilirsiniz.

### İşletim sistemi notları

- **Linux:** root olmadan ağ kartı kilitleme (`SO_BINDTODEVICE`) için bir kez şu izni verin:
  ```bash
  sudo setcap cap_net_raw+ep ./bondmux-client
  ```
- **macOS:** indirilen ikili dosya Gatekeeper uyarısı verirse:
  ```bash
  xattr -d com.apple.quarantine ./bondmux-client
  ```

---

## Yerel portlar

| Servis | Varsayılan |
|---|---|
| Web Kontrol Paneli ve JSON durum (`/api/status`, `/stats`) | `127.0.0.1:10882` |
| HTTP / HTTPS proxy | `127.0.0.1:10881` |
| SOCKS5 proxy | `127.0.0.1:10880` |

## Derleme ve test

Go 1.23+ gerekir. Harici Go bağımlılığı yoktur.

```bash
go vet ./...
go test -race -v ./...
```

## Lisans

GNU General Public License v3.0 ([LICENSE](../LICENSE)).
