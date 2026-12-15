# WireQuarry

[English](#english) · [Türkçe](#türkçe) · [Screenshots / Ekran görüntüleri](#screenshots--ekran-görüntüleri)

## English

WireQuarry is a self-hosted tool for network traffic investigations. Import a PCAP or PCAPNG to review packet evidence, trace an alert back to its flow, or compare what two capture points saw. The application analyses stored captures on the server.

### Start with Docker

Install Docker, Docker Compose, and OpenSSL. Then run these commands from the project directory.

```sh
./docker/install.sh up
./docker/install.sh code
```

1. Open [WireQuarry](http://127.0.0.1:8765/) and select English or Turkish.
2. Enter the one-time code from the terminal and create the administrator account. The code is valid for 30 minutes.
3. Explore the synthetic sample capture or select **Import PCAP** to open a file of up to 5 GiB. Use the compass button to start a tour of the current page.

The installer generates separate PostgreSQL administrator and application passwords and stores them locally. When updating, run `./docker/install.sh up` again with the same Compose project and settings. Use `./docker/install.sh stop` to stop the services and keep their data. [Installation and deployment guide](docs/architecture.md#first-docker-setup)

### 🔎 What you can investigate

| Area | Workflow |
| --- | --- |
| Packet filters | In **Packet list** or **Protocol details**, combine device and address filters with TCP flags, HTTP method and status, or DNS question type. The same filters apply to exports. |
| Follow TCP stream | Open a flow to view both directions as text or hex. Check capture gaps, conflicting segments, and the source packets behind the preview. |
| TCP stream graphs | Plot relative sequence numbers, throughput, retransmitted bytes, or round-trip time (RTT). Select a point to open its packet. |
| Decode as | Preview a flow or port as HTTP, DNS, or TLS. For example, inspect HTTP on TCP port 9001. Inspect decoded fields and their source packets. |
| FTP and TFTP files | Open **Transferred files** from an FTP control or TFTP request flow. Download a complete binary transfer and compare its SHA-256 with the value shown in the dialog. |
| HTTP and TLS | Inspect plaintext HTTP headers, body previews, visible TLS metadata such as SNI, and related packet evidence. |
| HTTP file extraction | Use **Files** to recover a plaintext response body or choose **Uploaded files** for a `multipart/form-data` request. Inspect each file’s SHA-256 and source packets. |
| Devices | Review device identities, IP history, and discovery sources. |
| Relationship graph | See which devices communicated. Filter the graph by device or time range. |
| Alerts | Review built-in and custom rule matches by severity. Reanalyse a stored capture after changing a rule. Existing alerts keep their review states. |
| Sensitive data | Scan packet payloads with built-in or custom rules. Click a masked finding to open the packet and jump to the matching bytes. Revealing the value marks an unreviewed finding as **Viewed**. |
| Capture comparisons and cases | Compare devices, domains, protocols, and alerts across captures. Keep related captures and packet evidence together in a case. |

For alert triage, open **Alerts**, inspect the rule and its evidence, then follow the flow to the source and destination packets. For sensitive data review, start in **Sensitive data findings** and check the packet and byte offset behind a masked match.

### Evidence and limits

The analysis depends on what the capture point recorded. For HTTPS, the available evidence comes from observable TLS metadata. The application does not decrypt TLS. A rule match identifies traffic worth reviewing. Check the packet and flow before drawing a conclusion.

### 🔐 Data and access

- **Storage.** PostgreSQL stores accounts, packet metadata, rules, and analysis results. A separate application volume stores the raw bytes used by Hex and packet exports. Include both volumes in backups.
- **Network access.** The default Docker setup listens on `127.0.0.1:8765`. Use the HTTPS LAN profile to grant access from other devices. [HTTPS over a LAN](docs/architecture.md#https-over-a-lan)
- **Team accounts.** Users can access their own uploads. The administrator manages accounts, password policy, two-step verification, audit logs, and SMTP. Public registration is off by default and supports optional email verification. [Account security](docs/account-security.md#english)
- **External lists.** DNS security lists, ad and tracker lists, and domain categories can be downloaded independently. WireQuarry matches the lists locally without sending captures to the providers. Set `WIREQUARRY_HOSTLIST_NETWORK=0` before startup to disable downloads. [Library settings](docs/usage.tr.md#advertising-tracking-and-domain-categories)

### Documentation

- [User guide](docs/usage.tr.md#english) — daily workflows, exports, and tests
- [Architecture and deployment](docs/architecture.md#english) — storage, networking, and migration
- [Account security and SMTP](docs/account-security.md#english) — access, account recovery, and email
- [API reference](http://127.0.0.1:8765/api-reference?lang=en) — routes, inputs, and responses on the running instance, available after signing in

---

## Türkçe

WireQuarry, kendi sunucunuzda çalışan bir ağ trafiği inceleme aracıdır. PCAP veya PCAPNG yükleyip alarmı tetikleyen akışa ve paketlere inebilir, iki yakalama noktasından alınan kayıtları karşılaştırabilirsiniz. Analiz, sunucuda saklanan yakalama üzerinden yapılır.

### Docker ile başlayın

Docker, Docker Compose ve OpenSSL kurulu bir makinede proje dizininden şu komutları çalıştırın.

```sh
./docker/install.sh up
./docker/install.sh code
```

1. [WireQuarry’yi açın](http://127.0.0.1:8765/) ve Türkçe veya İngilizceyi seçin.
2. Terminaldeki tek kullanımlık kodu girip yönetici hesabınızı oluşturun. Kod 30 dakika geçerlidir.
3. Sentetik örnek yakalamayı inceleyin veya **PCAP içe aktar** ile 5 GiB’a kadar bir dosya açın. Pusula düğmesi bulunduğunuz sayfanın turunu başlatır.

Kurucu, PostgreSQL yönetici ve uygulama parolalarını ayrı ayrı üretip yerelde saklar. Güncellemek için aynı Compose proje adı ve ayarlarla `./docker/install.sh up` komutunu yeniden çalıştırın. Servisleri durdurup verileri saklamak için `./docker/install.sh stop` kullanın. [Kurulum ve dağıtım kılavuzu](docs/architecture.md#docker-ile-ilk-kurulum)

### 🔎 Neleri inceleyebilirsiniz?

| Alan | İş akışı |
| --- | --- |
| Paket filtreleri | **Paket listesi** veya **Protokol detayı** ekranında cihaz ve adres filtrelerini TCP bayrakları, HTTP yöntemi ve durum kodu ya da DNS sorgu türüyle birleştirin. Dışa aktarma aynı filtreleri kullanır. |
| TCP akış takibi | Akışı açıp iki yönü metin veya HEX olarak okuyun. Eksik baytları, çelişen segmentleri ve önizlemeye kaynak olan paketleri inceleyin. |
| TCP akış grafikleri | Göreli sıra numarasını, aktarım hızını, yeniden iletilen baytları veya gidiş dönüş süresini (RTT) görüntüleyin. Bir veri noktasından ilgili paketi açın. |
| Protokol olarak çözümle | Akışı veya portu HTTP, DNS ya da TLS olarak önizleyin. Örneğin TCP 9001 portundaki HTTP trafiğini inceleyin. Çözümlenen alanları ve kaynak paketleri görün. |
| FTP ve TFTP dosyaları | FTP kontrol veya TFTP istek akışından **Aktarılan dosyalar** penceresini açın. Tam ikili aktarımı indirin ve SHA-256 özetini ekrandaki değerle karşılaştırın. |
| HTTP ve TLS | Şifresiz HTTP başlıklarını, gövde önizlemelerini, SNI gibi görülebilen TLS bilgilerini ve ilgili paketleri inceleyin. |
| HTTP dosya çıkarma | **Dosyalar** penceresinde şifresiz yanıt gövdesini çıkarın veya `multipart/form-data` isteği için **Yüklenen dosyalar** sekmesini açın. Her dosyanın SHA-256 özetini ve kaynak paketlerini görün. |
| Cihazlar | Cihaz kimliklerini, IP geçmişini ve gözlem kaynaklarını inceleyin. |
| İlişki ağı | Hangi cihazların birbirleriyle haberleştiğini görün. Ağı seçili cihazlara veya zaman aralığına göre filtreleyin. |
| Alarmlar | Yerleşik ve özel kural eşleşmelerini önem sırasıyla inceleyin. Kural değişince yakalamayı yeniden analiz edin. Mevcut alarmların inceleme durumları korunur. |
| Hassas veriler | Paket yüklerini yerleşik veya özel kurallarla tarayın. Maskeli bulguya tıklayınca paketle birlikte HEX açılır ve ilgili baytlara kayar. İncelenmemiş bir bulgunun değeri açıldığında durumu **Görüldü** olur. |
| Karşılaştırmalar ve vakalar | Yakalamalardaki cihazları, alan adlarını, protokolleri ve alarmları karşılaştırın. İlgili yakalamaları ve paket kanıtlarını bir vakada toplayın. |

Alarm incelemesine **Alarmlar** sayfasından başlayın. Kuralı ve kanıtı açıp akışın kaynak ve hedef paketlerine inin. Hassas veri incelemesinde **Hassas veri bulguları** tablosundan eşleşmeyi, paket numarasını ve ilgili bayt ofsetini kontrol edin.

### Kanıt ve analiz sınırları

İnceleme, yakalama noktasında kaydedilen paketlerle sınırlıdır. HTTPS kayıtlarında yalnızca yakalamada okunabilen TLS metaverisi kullanılır. Uygulama TLS şifresini çözmez. Kural eşleşmesi incelemeye değer trafiği işaretler. Karar vermeden önce paketi ve akışı kontrol edin.

### 🔐 Veri ve erişim

- **Depolama.** PostgreSQL hesapları, paket metaverisini, kuralları ve analiz sonuçlarını saklar. HEX ve dışa aktarma işlemlerinde kullanılan ham baytlar ayrı bir uygulama volume’unda tutulur. Yedeklemeye her iki volume’u da dahil edin.
- **Ağ erişimi.** Varsayılan Docker kurulumu `127.0.0.1:8765` adresinde dinler. Ağdaki diğer cihazlardan erişim için HTTPS LAN profilini kullanın. [LAN üzerinden HTTPS](docs/architecture.md#lan-üzerinden-https)
- **Ekip hesapları.** Kullanıcılar kendi yüklemelerine erişebilir. Yönetici hesapları, parola politikasını, iki adımlı doğrulamayı, denetim kayıtlarını ve SMTP’yi yönetir. İlk kurulumda kapalı olan herkese açık kaydı e-posta doğrulamasıyla veya doğrulamasız açabilirsiniz. [Hesap güvenliği](docs/account-security.md#türkçe)
- **Dış kaynak listeleri.** DNS güvenlik listelerini, reklam ve takip listelerini ve alan adı kategorilerini ayrı ayrı indirebilirsiniz. WireQuarry liste eşleştirmesini yerelde yapar. Yakalamalar sağlayıcılara gönderilmez. İndirmeleri kapatmak için ilk çalıştırmadan önce `WIREQUARRY_HOSTLIST_NETWORK=0` ayarlayın. [Kütüphane ayarları](docs/usage.tr.md#reklam-takip-ve-alan-adı-kategorileri)

### Belgeler

- [Kullanım kılavuzu](docs/usage.tr.md#türkçe) — günlük iş akışları, dışa aktarma ve testler
- [Mimari ve dağıtım](docs/architecture.md#türkçe) — depolama, ağ erişimi ve geçiş
- [Hesap güvenliği ve SMTP](docs/account-security.md#türkçe) — erişim, hesap kurtarma ve e-posta
- [API kılavuzu](http://127.0.0.1:8765/api-reference) — çalışan uygulamada oturum açtıktan sonra erişebileceğiniz istek yolları, girdiler ve yanıtlar


## Screenshots / Ekran görüntüleri

The screenshots use synthetic captures, including WireQuarry’s built-in sample. Görsellerde WireQuarry’nin yerleşik örneği dahil sentetik yakalamalar kullanıldı.

### Session overview / Oturum özeti

![WireQuarry dashboard showing packet counts, device types, alerts, and findings](docs/screenshots/dashboard.png)

### Packet list and details / Paket listesi ve ayrıntısı

![WireQuarry packet table with column filters and the selected packet’s details](docs/screenshots/packets.png)

### Relationship graph / İlişki ağı

![WireQuarry graph showing connections between devices in the sample capture](docs/screenshots/relationships.png)

### Alerts / Alarmlar

![WireQuarry alert table with severity and status filters, bulk selection, and links to alert details](docs/screenshots/alerts.png)

### Sensitive data findings / Hassas veri bulguları

![WireQuarry sensitive data findings table with masked values, review states, and filters](docs/screenshots/sensitive-findings.png)

### TCP stream graphs / TCP akış grafikleri

![Relative TCP sequence numbers by direction with a source packet selected](docs/screenshots/tcp-stream-graphs-en.png)

[Detailed workflow](docs/usage.tr.md#tcp-streams-and-protocol-fields) · [Türkçe ekran görüntüsü ve kullanım](docs/usage.tr.md#tcp-akışı-ve-protokol-alanları)

### FTP file extraction / FTP dosya çıkarma

![Recovered binary FTP file with direction, status, size, SHA-256 and source packets](docs/screenshots/ftp-file-extraction-en.png)

[FTP and TFTP workflow](docs/usage.tr.md#ftp-and-tftp-files) · [Türkçe ekran görüntüsü ve kullanım](docs/usage.tr.md#ftp-ve-tftp-dosyaları)

### HTTP multipart uploads / HTTP multipart yüklemeleri

![HTTP uploaded files tab displaying the selected form attachment and its SHA-256](docs/screenshots/http-multipart-extraction-en.png)

[Multipart upload workflow](docs/usage.tr.md#files-uploaded-over-http) · [Türkçe ekran görüntüsü ve kullanım](docs/usage.tr.md#http-ile-yüklenen-dosyalar)
