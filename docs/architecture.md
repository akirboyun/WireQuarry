# WireQuarry · Mimari ve dağıtım / Architecture and deployment

[Türkçe](#türkçe) · [English](#english)

## Türkçe

### Uygulama sınırları

Tarayıcı, yakalamayı WireQuarry sunucusuna yükler. Ayrıştırma ve kural değerlendirmesi sunucuda çalışır. Ağ erişimi açık olduğunda kütüphane dosyalarını sunucu indirir ve yakalamayla yerelde eşleştirir. Kütüphane sağlayıcılarına paket veya alan adı sorgusu gönderilmez.

| Bileşen | Görevi |
| --- | --- |
| React arayüzü | Yakalamaları inceleme, trafik analizi ve hesap yönetimi. Ağ incelemesi ile Analiz çalışma alanı kendi adreslerinden açılır. Paket, akış ve HEX ayrıntıları inceleme içinde açılır. |
| FastAPI | Oturum ve yakalama yetkilerini denetler. Yönetici tüm yakalamaları, kullanıcı kendi yakalamalarını görür. |
| Python işleyicileri | PCAP içe aktarma, alarm yeniden analizi ve hassas veri taraması ayrı süreçlerde çalışır. Uygulama çalışma alanı kilidiyle tek örnek olarak çalışır. |
| PostgreSQL | Hesapları, oturumları, yakalama metaverisini, paket ve akış indekslerini, kuralları, vakaları ve inceleme durumlarını saklar. |
| Uygulama depolaması | Ham `.frames` dosyalarını, kütüphane önbelleğini, yerel anahtarları ve MAC/ad bilgileri için `mac-addresses.sqlite3` arşivini saklar. DuckDB, analiz sonuçlarını karşılaştırmak için kullanılır. |

Compose, WireQuarry ile PostgreSQL’i ayrı container’larda başlatır. Uygulama verileri `wirequarry_workspace`, veritabanı ise `wirequarry_postgres` volume’unda kalır. WireQuarry, container içinde ayrıcalıksız bir kullanıcıyla ve PostgreSQL’de kısıtlı bir rolle çalışır. PostgreSQL portu Docker ağına açıktır. WireQuarry’yi varsayılan ayarlarla aynı makineden `127.0.0.1:8765` adresinde açabilirsiniz. Docker Desktop kullanırken yükleyen kişinin adresi yerine ağ köprüsünün IP’si kayda geçebilir. [Kullanım kılavuzu](usage.tr.md#türkçe)

### Kayıt ve parola verileri

PostgreSQL’de `registration_settings` tablosu herkese açık kayıt, e-posta doğrulaması ve CAPTCHA ayarlarını tutar. `password_policies` tablosundaki `global` kaydı uzunluk sınırlarını ve zorunlu karakter türlerini tüm hesaplar için tanımlar. Kayıt yoksa varsayılan politika 15–128 karakterdir. Politika değişikliği mevcut parola özetlerini değiştirmez.

Doğrulamalı kayıtta `registration_requests` tablosuna e-posta, kullanıcı adı, dil, profil, bağlantı anahtarının SHA-256 özeti ve son geçerlilik zamanı yazılır. Bu aşamada parola alınmaz. Uygulama e-postayı arka planda SMTP sunucusuna iletir. Gönderim hatası alırsa ilgili isteği siler.

Onay sırasında sunucu, parola özetini hesaplamadan önce ve hesabı kaydeden veritabanı işlemi içinde bağlantıyı ve güncel politikayı denetler. Hesabın `accounts` tablosuna eklenmesi ve bekleyen isteğin silinmesi aynı işlemde gerçekleşir. Böylece eşzamanlı iki onay aynı bağlantıyı iki kez kullanamaz. Doğrulamasız kayıt doğrudan `accounts` tablosuna yazılır.

Mevcut hesapların davet ve parola sıfırlama bağlantıları ayrı bir tabloda, `account_password_links` içinde tutulur. Hesap başına tek bağlantı özeti saklanır. [Kayıt ayarları ve bağlantıların geçerliliği](account-security.md#herkese-açık-kayıt-ve-e-posta-doğrulaması)

### HTTP dosyalarının çıkarılması

WireQuarry, seçili HTTP işleminin akışını saklanan `.frames` dosyasından yeniden okur. Paket indeksini, TCP sıra numaralarını ve HTTP gövde sınırlarını kullanır. Sunucunun yanıtı tamamlanmışsa uygulama dosya bilgilerini ve SHA-256 özetini döndürür. İndirme isteği aynı denetimleri tekrar çalıştırır ve gövdeyi geçici dosyadan ek olarak gönderir.

Multipart istekleri yeniden okunurken HTTP aktarım çerçevesi ayrılır. Form parçaları akış halinde ayrıştırılır ve yalnızca seçilen dosya parçasının baytları geçici dosyaya yazılır.

Hazırlama ve aktarım başına bir kapasite yuvası kullanılır. Uygulama aynı anda iki dosya işlemi kabul eder. Aktarım tamamlandığında veya bağlantı kesildiğinde geçici dosya kapatılır. Çıkarılan dosyalar PostgreSQL’e veya çalışma alanı arşivine eklenmez. Salt okunur Docker imajı, geçici yazım için `/tmp` alanına ihtiyaç duyar.

### Docker ile ilk kurulum

Yeni kurulumda proje dizininden şu komutları çalıştırın.

```sh
./docker/install.sh up
./docker/install.sh code
```

İlk çalıştırmada kurucu, PostgreSQL yönetici ve uygulama parolalarını ayrı ayrı üretip `.wirequarry/install/wirequarry/secrets/` altında saklar. Compose, parolaları yalnızca ilgili servise dosya olarak bağlar. Bu dizini veritabanı volume’uyla birlikte güvenli biçimde yedekleyin. Yeniden başlatma aynı dosyaları kullanır. Kurulum kodu 30 dakika geçerlidir. Yeniden kod üretmek önceki kodu geçersiz kılar.

Mevcut kurulumlarda aynı volume’ları ve Compose komutunu kullanın. Örneğin `docker compose --env-file .wirequarry/docker.env up --build -d --wait`. Kurucuyla başlattığınız bir kurulumu güncellemek için aynı Compose proje adı ve ayarlarla `./docker/install.sh up` komutunu tekrar çalıştırın. Kullanılan PostgreSQL volume’u ve parolaları korunur. Harici PostgreSQL kullanan dağıtımlarda uygulama container’ına `WIREQUARRY_DATABASE_URL` verilebilir.

İlk çalıştırmadan önce liste indirmelerini kapatmak için bir ortam dosyasında `WIREQUARRY_HOSTLIST_NETWORK=0` ayarlayın ve `WIREQUARRY_INSTALL_ENV_FILE` ile dosyanın yolunu kurucuya verin.

### LAN üzerinden HTTPS

1. Makineye atanmış özel IPv4 adresini `.wirequarry/docker.env` dosyasındaki `WIREQUARRY_LAN_HOST` değişkenine yazın.
2. Uygulama volume’unda `tls/wirequarry.crt` ve `tls/wirequarry.key` dosyalarını sağlayın. Sertifikanın konu alternatif adlarında özel IP ve `127.0.0.1` bulunmalı. Anahtarın erişimini uygulama kullanıcısıyla sınırlayın.
3. Aşağıdaki Compose komutuyla HTTPS’i hem özel IP’ye hem `127.0.0.1` adresine bağlayın.
4. İstemci cihazlarda sertifikayı imzalayan CA’ya veya kullanılan kendinden imzalı açık sertifikaya güven sağlayın. E-posta davetleri ve parola bağlantıları için istemcilerin erişebildiği HTTPS adresini `WIREQUARRY_PUBLIC_URL` olarak ayarlayın. [SMTP ayarları](account-security.md#smtp)

```sh
docker compose --env-file .wirequarry/docker.env -f compose.yaml -f docker/compose.lan.yaml up --build -d --wait
```

Kurucuyla başlatılan dağıtımlarda sertifikayı uygulama volume’una ekledikten sonra `WIREQUARRY_INSTALL_LAN=1 WIREQUARRY_INSTALL_ENV_FILE=.wirequarry/docker.env ./docker/install.sh up` kullanın.

### Mevcut çalışma alanından geçiş

`python -m wirequarry.retain_workspace /legacy/packetlens.sqlite3` eski SQLite veritabanını salt okunur açar. Komutu hesap veya yakalama içermeyen bir hedefte çalıştırın. Komut, yönetici hesabını, kayıtlı alarm ve regex kurallarını, yerleşik kural ayarlarını, cihaz türlerini ve arşivlenmiş protokol kurallarını PostgreSQL’e taşır. Yakalamalar, açık oturumlar ve kayıtlı filtreler eski çalışma alanında kalır. Arşivdeki protokol kurallarını yeni bir PCAP içe aktarırken seçebilirsiniz.

MAC adresleri ve cihaz adları `WIREQUARRY_DATA_DIR` altındaki SQLite kimlik arşivinde tutulur. Yeni yakalamaların MAC bilgisi hem PostgreSQL’de sorgulanabilir hem arşive eklenir. Yöneticiye ait adlar, aynı MAC sonraki bir yönetici yakalamasında görülünce kullanılabilir.

Geçiş tamamlandığında PostgreSQL’de yönetici ve kural kayıtlarını, SQLite’ta MAC ve ad sayılarını doğrulayın. Eski çalışma alanının kaldırılması ayrı bir yönetim işlemidir.

### Ekip içi kullanım ve açık kaynak yayını

- Ekip dağıtımında tek uygulama örneği, kalıcı depolama ve PostgreSQL kullanılır. Ekip erişimi vermeden önce TLS bağlantısını ve hesap rollerini doğrulayın. Geri yükleme denemesinde PostgreSQL, çalışma alanı ve dağıtıma ait sırların birlikte kullanılabildiğini kontrol edin.
- Birden fazla uygulama örneği için ortak dosya deposu ve dağıtık iş sahipliği gerekir.
- GitHub’a kaynak kodu, sentetik test üreticileri ve lisans bildirimleri eklenebilir. Gerçek PCAP’leri, çalışma alanını, yerel kuralları, anahtarları, ortam sırlarını ve özel denetim çıktılarını depo dışında tutun. Proje ve üçüncü taraf verilerinin lisanslarını yayından önce gözden geçirin.

## English

### Application boundaries

The browser uploads the capture to the WireQuarry server. The server parses packets and evaluates detection rules. When library downloads are enabled, the server fetches the list files and matches them locally. Library providers do not receive captured packets or domain lookups.

| Component | Responsibility |
| --- | --- |
| React interface | Capture review, traffic analysis, and account administration. Network review and the Analysis workspace have their own routes. Packet, flow, and hex details open within the review. |
| FastAPI | Enforces session and capture permissions. The administrator can see all captures. Users can see their own. |
| Python workers | PCAP import, alert reanalysis, and sensitive data scans run in separate processes. A workspace lock limits the application to one instance per workspace. |
| PostgreSQL | Stores accounts, sessions, capture metadata, packet and flow indexes, rules, cases, and review states. |
| Application storage | Keeps raw `.frames` files, the library cache, local keys, and a `mac-addresses.sqlite3` archive for MAC addresses and device names. DuckDB is used to compare analysis results. |

Compose starts WireQuarry and PostgreSQL in separate containers. The app keeps its files in `wirequarry_workspace`, and PostgreSQL keeps the database in `wirequarry_postgres`. WireQuarry runs as an unprivileged container user and connects with a restricted PostgreSQL role. The database port stays inside the Docker network. By default, open WireQuarry from the host at `127.0.0.1:8765`. With Docker Desktop, the upload record may show the network bridge address. [User guide](usage.tr.md#english)

### Registration and password data

PostgreSQL stores public registration, email verification, and CAPTCHA settings in `registration_settings`. The `global` row in `password_policies` defines length limits and required character types for all accounts. Without a stored policy, passwords must be 15–128 characters long. Changing the policy leaves existing password hashes intact.

For verified registration, `registration_requests` stores the email address, username, locale, profile, SHA-256 digest of the link token, and expiry time. No password is collected at this stage. The application submits the email to SMTP in the background and deletes the corresponding request if submission fails.

The server checks the link and current policy before hashing the password and again inside the transaction that creates the account. Inserting the `accounts` row and deleting the pending request happen in one transaction, so two concurrent confirmations cannot redeem the same link twice. Registration without verification writes directly to `accounts`.

Invitations and password resets for existing accounts use a separate table, `account_password_links`, with one link digest per account. [Registration settings and link validity](account-security.md#public-registration-and-email-verification)

### HTTP file recovery

WireQuarry replays the selected HTTP flow from stored `.frames` data, using the packet index, TCP sequence numbers, and HTTP body boundaries. For a complete response it returns file metadata and a SHA-256 hash. A download runs the same checks again and streams the body from a temporary file as an attachment.

For multipart requests, the replay removes HTTP transfer framing and parses parts incrementally. Only the selected file part is written to the temporary file.

The application accepts two concurrent file operations. Each operation holds its slot through recovery and transfer. The temporary file is closed on completion or disconnect, and recovered files are kept out of PostgreSQL and the workspace archive. The read-only Docker image needs a writable `/tmp` mount for these files.

### First Docker setup

From the project directory, run the following for a new installation.

```sh
./docker/install.sh up
./docker/install.sh code
```

The installer generates separate PostgreSQL administrator and application passwords under `.wirequarry/install/wirequarry/secrets/`. Compose mounts each secret as a file in the services that need it. Back up this directory securely alongside the database volume. Restarts reuse the same files. The setup code is valid for 30 minutes. Issuing a new code invalidates the previous one.

For an existing deployment, use the same volumes and Compose command, for example `docker compose --env-file .wirequarry/docker.env up --build -d --wait`. The installer does not generate credentials for an existing PostgreSQL volume. To update an installer-managed deployment, run `./docker/install.sh up` with the original Compose project name and settings. Deployments with external PostgreSQL can pass `WIREQUARRY_DATABASE_URL` to the application container.

To block library downloads before startup, set `WIREQUARRY_HOSTLIST_NETWORK=0` in an environment file and pass its path through `WIREQUARRY_INSTALL_ENV_FILE`.

### HTTPS over a LAN

1. Set `WIREQUARRY_LAN_HOST` in `.wirequarry/docker.env` to the private IPv4 address assigned to the host.
2. Place `tls/wirequarry.crt` and `tls/wirequarry.key` in the application volume. The certificate’s subject alternative names should include the private IP and `127.0.0.1`. Restrict access to the key to the app user.
3. Run the Compose command below to bind HTTPS to the private IP and `127.0.0.1`.
4. Trust the issuing CA or the self-signed public certificate on client devices. For email invitations and password links, set `WIREQUARRY_PUBLIC_URL` to an HTTPS address those devices can reach. [SMTP settings](account-security.md#email-and-smtp)

```sh
docker compose --env-file .wirequarry/docker.env -f compose.yaml -f docker/compose.lan.yaml up --build -d --wait
```

For an installer-managed deployment, add the certificate to the application volume, then run `WIREQUARRY_INSTALL_LAN=1 WIREQUARRY_INSTALL_ENV_FILE=.wirequarry/docker.env ./docker/install.sh up`.

### Migrating an existing workspace

`python -m wirequarry.retain_workspace /legacy/packetlens.sqlite3` opens the old SQLite database in read-only mode. It transfers one administrator account, saved alert and regex rules, built-in rule overrides, the device type catalog, and archived protocol rule sets to the new workspace over the deployment’s configured PostgreSQL connection. The destination must have no accounts or captures. Captures, active sessions, and saved filters stay outside the migration. Archived protocol rules are selectable when importing a new PCAP.

The SQLite identity archive in `WIREQUARRY_DATA_DIR` keeps MAC addresses and device names. MAC addresses from new captures are searchable in PostgreSQL and are also added to the archive. An administrator’s device names can be reused when later captures owned by that administrator contain the same MAC addresses.

After migration, check the administrator and rule records in PostgreSQL. Compare the MAC address and device name counts in the SQLite archive before retiring the old workspace.

### Team deployments and open source

- Team deployments use one application instance, persistent storage, and PostgreSQL. Before granting team access, verify TLS and account roles. Test recovery with the PostgreSQL backup, workspace files, and deployment secrets together.
- Multiple instances would require shared file storage and distributed job ownership.
- A public GitHub repository can include source code, synthetic fixture generators, and required license notices. Keep real captures, workspace data, local rules, keys, environment secrets, and private audit output out of the repository. Review project and third-party data licenses before publishing.
