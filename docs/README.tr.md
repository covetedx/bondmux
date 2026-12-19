# BondMux (Türkçe)

Go standart kütüphanesiyle yazılmış, sürücü gerektirmeyen TCP hat birleştirici. Bilgisayardaki 2 veya daha fazla internet bağlantısını (Wi-Fi + USB mobil veri, Wi-Fi + Ethernet vb.) yerel bir HTTP/HTTPS ve SOCKS5 proxy altında birleştirir.

English documentation: [../README.md](../README.md)

![BondMux Web UI](screenshot.png)

## Nasıl çalışır?

- Her ağ kartına ayrı TLS 1.3 tünelleri açar ve veriyi 64 KB parçalar halinde hatlara dağıtır.
- `minRTT` tabanlı BDP akış kontrolü ve Linux tarafında `TCP_NOTSENT_LOWAT` + BBR kullanır; yavaş hat hızlı hattı kilitlemez.
- Kablo çıktığında veya hat koptuğunda yarım kalan parçaları çalışan diğer hatta aktarır.
- Windows (`IP_UNICAST_IF`), Linux (`SO_BINDTODEVICE`) ve macOS (`IP_BOUND_IF`) üzerinde doğrudan ağ kartı kilitleme destekler.
- TUN sürücüsü kurmaz ve işletim sistemi yönlendirme tablosunu değiştirmez (RDP bağlantısını kesmez).

## Sunucu kurulumu

Linux VPS güvenlik duvarında TCP `10550` portunu açın.

### Docker Compose

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
docker compose up -d
docker compose exec bondmux bondmux-server -config /data/server.json -print-uri -public-host SUNUCU_IP
```

Docker kullanırken ana Linux sunucuda TCP BBR açılması önerilir:

```bash
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
```

### Linux systemd kurulumu

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
./deploy/install.sh --public-host=SUNUCU_IP
```

Kurulum sonunda istemci için `bondmux://...` bağlantı adresi ekrana yazdırılır.

## İstemci kullanımı

[Releases](https://github.com/covetedx/bondmux/releases) sayfasından ikili dosyayı indirin veya derleyin:

```bash
go build -o bondmux-client ./cmd/bondmux-client
```

### Web arayüzü

`bondmux-client` dosyasını parametresiz çalıştırın (veya çift tıklayın). Tarayıcıda `http://127.0.0.1:10882/` açılır; sunucudan gelen `bondmux://...` adresini yapıştırıp **Connect** ile bağlanabilirsiniz. İsterseniz **External SOCKS5 links** bölümünden harici bir yerel SOCKS5 tünelini (Xray, Happ, SSH `-D`, RDPSafe-VPN vb.) fiziksel ağ kartlarıyla hibrit olarak birleştirebilirsiniz. Windows'ta üst kısımdaki **System Proxy** anahtarıyla sistem proxy'si açılıp kapatılabilir (program kapanırken eski ayar geri yüklenir).

### Komut satırı

```bash
bondmux-client -uri "bondmux://TOKEN@SUNUCU_IP:10550?pin=PIN" -auto -system-proxy
```

Linux üzerinde root olmadan `SO_BINDTODEVICE` kullanmak için:

```bash
sudo setcap cap_net_raw+ep ./bondmux-client
```

macOS üzerinde indirilen dosya Gatekeeper uyarısı verirse:

```bash
xattr -d com.apple.quarantine ./bondmux-client
```

## Yerel portlar

- Web arayüzü: `http://127.0.0.1:10882/`
- HTTP / HTTPS proxy: `127.0.0.1:10881`
- SOCKS5 proxy: `127.0.0.1:10880`

Örnek yapılandırma dosyaları [configs/](../configs/) altındadır.

## Lisans

GNU General Public License v3.0 ([LICENSE](../LICENSE)).
