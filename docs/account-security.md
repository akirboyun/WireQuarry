# WireQuarry · Hesap güvenliği ve SMTP / Account security and SMTP

[Türkçe](#türkçe) · [English](#english)

## Türkçe

### Hesap ve oturum yönetimi

Kullanıcı listesinde genel arama kullanıcı adı, ad soyad, e-posta ve kurum alanlarını tarar. Sütun başlıklarının altındaki filtreleri birlikte kullanabilirsiniz. Son giriş tarihi tarayıcının yerel saatine göre değerlendirilir. Tarih ve sayı aralıklarında iki sınır da dahildir. Erişimi kaldırılmış hesapları görmek için **Hesap durumu** filtresinden bu seçeneği işaretleyin.

Yönetici rolü tüm yakalamalara erişebilir. Kullanıcı rolü kendi yüklemeleriyle sınırlıdır. Oturum sekiz saat geçerlidir ve tarayıcı çerezi `HttpOnly` ile `SameSite=Strict` kullanır. HTTPS bağlantısında çerez ayrıca `Secure` olarak işaretlenir.

- **Yönetim paneli → Kullanıcılar** bölümünden kullanıcı oluşturabilir, adını, soyadını, e-posta adresini, kurumunu, ülkesini, pozisyonunu ve e-posta dilini düzenleyebilirsiniz. Kullanıcının ayrıntısını açarak son girişini, açık oturumlarını, yüklediği yakalamaları ve hesap geçmişini görebilirsiniz. Hesabı askıya aldığınızda açık oturumlar kapanır. Erişimi kaldırılan hesabın yakalamalarını yönetici incelemeye devam edebilir.
- Yeni kullanıcı ilk parolasını davet bağlantısından belirler. Yönetici parola sıfırlaması için aynı ekrandan yeni bir bağlantı oluşturabilir. Bu işlemde yönetici parolası, iki adımlı doğrulama açıksa doğrulama kodu da istenir. Bağlantıyı 30 dakika içinde bir kez kullanabilirsiniz. Yeni bir bağlantı oluşturursanız eski bağlantı kapanır. Parola değiştiğinde önceki oturumlar kapatılır.
- **Yönetim paneli → Güvenlik → Parola politikası** bölümünde **Düzenle** seçeneğini açın. Varsayılan uzunluk 15–128 karakterdir. Alt sınır 8–128, üst sınır 64–128 olabilir. Büyük harf, küçük harf, rakam ve özel karakter koşullarını ayrı ayrı seçebilirsiniz. Boşluk özel karakter sayılmaz.
- Kaydetmek için yönetici parolanızı ve etkinse doğrulama kodunuzu girin. Kural, yeni kayıtlar, davetler, parola sıfırlama ve parola değişikliği için geçerlidir. Mevcut parolalarla giriş devam eder.
- Unicode karakterler ve boşluk kullanılabilir. Uygulama yaygın parolaları yerel bir listeyle denetler ve parolaları Argon2id ile saklar. Liste, SecLists xato-net veri setinden uzunluk koşuluna uyan 6.000 benzersiz değerin özetini içerir. [Veri seti](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt) · [Lisans](../backend/wirequarry/data/SecLists-LICENSE.txt)

### İki adımlı doğrulama ve denetim

- **Hesap güvenliği** ekranında bir TOTP doğrulama uygulamasını QR koduyla veya kurulum anahtarıyla bağlayın. Kurtarma kodları bir kez gösterilir ve her kod bir kez kullanılabilir. Diğer tarayıcı oturumlarını aynı ekrandan kapatabilirsiniz.
- **Yönetim paneli → Güvenlik** bölümünden kullanıcı için iki adımlı doğrulamayı zorunlu kılabilir veya sıfırlayabilirsiniz. Sıfırlama eski anahtarı ve kurtarma kodlarını iptal eder. Kullanıcı sonraki girişte doğrulamayı yeniden kurar.
- **Yönetim paneli → Denetim kayıtları** girişleri, kullanıcı işlemlerini, doğrulama değişikliklerini, kurtarma kodu kullanımını ve e-posta işlemlerini gösterir. Kayıtlar parola, doğrulama anahtarı, kurtarma kodu, oturum çerezi ve e-posta bağlantısı içermez.

Uygulama volume’undaki `account-factor.key` dosyası PostgreSQL’deki şifreli doğrulama kayıtları ve SMTP parolası için gerekir. Dosya erişimini uygulama kullanıcısıyla sınırlayın. Anahtar ile PostgreSQL yedeğini erişimi kısıtlı ayrı konumlarda saklayın.

Yönetici doğrulama uygulamasına ve kurtarma kodlarına erişemiyorsa yerel parola kurtarma komutuna `--reset-mfa` ekleyin. Bu işlem yeni bir parola belirler, açık oturumları kapatır ve sonraki girişte doğrulamayı yeniden kurmayı gerektirir. [Yönetici parolasını kurtarma](#yönetici-parolasını-kurtarma)

### Yönetici parolasını kurtarma

Docker sunucusunda proje dizinine geçin. `install.sh` ile kurduysanız aşağıdaki yardımcı komutu kullanın. Özel proje adı veya ortam dosyası kullandıysanız ilk kurulumdaki `COMPOSE_PROJECT_NAME` ve `WIREQUARRY_INSTALL_ENV_FILE` değerlerini tekrar verin.

```sh
wq_compose() (
  project=${COMPOSE_PROJECT_NAME:-wirequarry}
  export WIREQUARRY_INSTALL_SECRETS="$PWD/.wirequarry/install/$project/secrets"
  export WIREQUARRY_INSTALL_APP_IMAGE="wirequarry:$project-app"
  export WIREQUARRY_INSTALL_POSTGRES_IMAGE="wirequarry:$project-postgres"
  env_file=${WIREQUARRY_INSTALL_ENV_FILE:-.env}
  if [ ! -f "$env_file" ] && [ -z "${WIREQUARRY_INSTALL_ENV_FILE:-}" ]; then
    env_file=/dev/null
  fi
  command docker compose -p "$project" --env-file "$env_file" \
    -f compose.yaml -f docker/compose.install.yaml "$@"
)
```

Eski Compose kurulumunda `wq_compose` için aşağıdaki tanımı kullanın. Özel bir Compose proje adı kullandıysanız aynı adı verin.

```sh
wq_compose() {
  docker compose --env-file .wirequarry/docker.env -f compose.yaml "$@"
}
```

LAN HTTPS kurulumunda kullandığınız tanıma, `"$@"` öncesinde `-f docker/compose.lan.yaml` ekleyin. Ardından PostgreSQL çalışırken yalnız uygulamayı durdurup parolayı terminalden belirleyin.

```sh
wq_compose stop app
wq_compose run --rm --no-deps app python -m wirequarry.accounts --reset-admin
wq_compose up -d --no-deps --wait app
```

### Herkese açık kayıt ve e-posta doğrulaması

İlk kurulumda herkese açık kayıt kapalıdır. Kaydı açmadan önce kullanıcıların e-posta adreslerini doğrulamasını isteyip istemediğinize karar verin.

1. Doğrulama için [SMTP](#smtp) ayarlarını yapın. `WIREQUARRY_PUBLIC_URL` değerini kullanıcıların erişebildiği HTTPS adresine ayarlayın. Bir test e-postası gönderin. Adres veya SMTP eksikse WireQuarry doğrulamalı kaydı açmaz.
2. **Yönetim paneli → Güvenlik → Kayıt ve giriş koruması → Ayarları düzenle** yolunu izleyin. **Herkese açık kayda izin ver** seçeneğini açın. **Kayıtta e-posta doğrulamasını zorunlu tut** seçeneğini ihtiyacınıza göre ayarlayın.
3. Yönetici parolanızı ve iki adımlı doğrulama etkinse kodunuzu girip kaydedin.

**Doğrulama açıkken** kullanıcı kayıt formunda parola girmez. E-postadaki tek kullanımlık bağlantı 30 dakika geçerlidir. Kullanıcı bağlantıyı açıp geçerli bir parola kaydettiğinde hesap oluşturulur ve adres doğrulanmış olarak işaretlenir. Ardından kullanıcı oturum açar.

Parola kaydedilirken o anda geçerli olan politika uygulanır. Örneğin e-posta gönderildikten sonra minimum uzunluğu 15’ten 19’a çıkarırsanız 18 karakterlik parola reddedilir. Başarısız deneme bağlantıyı tüketmez. Süresi dolmadan aynı bağlantıyla yeniden deneyebilirsiniz.

**Doğrulama kapalıyken** kullanıcı parolayı kayıt formunda belirler. Hesap hemen açılır ve e-posta adresi doğrulanmamış olarak kaydedilir.

**Bekleyen bağlantılar** herkese açık kaydı veya e-posta doğrulamasını kapattığınızda iptal edilir. Ayarı yeniden açmak bağlantıları geçerli hale getirmez. Kullanıcının yeniden başvurması gerekir. Mevcut hesaplar oturum açmaya devam eder.

Kayıt isteğinin alınması e-postanın teslim edildiğini garanti etmez. E-posta gelmediyse gereksiz posta klasörünü, SMTP teslim kayıtlarını ve bekleyen başvuruyu kontrol edin. Bağlantı açılmıyorsa genel HTTPS adresinin alıcıdan erişilebilir olduğunu doğrulayın. Destek taleplerine bağlantıyı veya doğrulama kodunu eklemeyin.

### Giriş ve kayıt CAPTCHA’sı

**Yönetim paneli → Güvenlik → Kayıt ve giriş koruması** bölümünden CAPTCHA’yı kapatabilir, yalnızca girişte, yalnızca kayıtta veya her iki formda etkinleştirebilirsiniz. İlk kurulumda herkese açık kayıt kapalı gelir. Kaydı açarsanız e-posta doğrulamasını ayrıca ayarlayabilirsiniz. Ayarları kaydetmek için yönetici parolanızı ve açıksa iki adımlı doğrulama kodunuzu girin.

WireQuarry, yerleşik CAPTCHA’yı kendi sunucusundan yükler. Her doğrulama yalnızca açıldığı formda, üç dakika boyunca ve bir kez kullanılabilir. Sunucu, doğrulama isteği oluşturma ve deneme sayısını sınırlar. Tarayıcıda kriptografik işlemler için HTTPS veya yerel `localhost` adresi kullanın.

### SMTP

1. **Yönetim paneli → E-posta / SMTP** ekranından sunucuyu, portu, TLS türünü ve gönderen adresini ayarlayın. İsterseniz gönderen adı ve SMTP kullanıcı bilgilerini de ekleyin. Sunucu, port, TLS türü veya kullanıcı adı değişirse parolayı yeniden girin. SMTP parolası şifreli saklanır.
2. **SMTP ayarlarını kaydet** işlemini yönetici parolasıyla, iki adımlı doğrulama açıksa doğrulama koduyla onaylayın.
3. SMTP yapılandırmasını kaydettikten sonra bir test e-postası gönderip alıcı posta kutusunu kontrol edin. Panel yönetici profilindeki adresi önerir. Başka bir test alıcısı da girebilirsiniz. Test gönderimi, ayarları kaydetmekle aynı doğrulamayı gerektirir.

SMTP ayarlarını dağıtım sırasında `.wirequarry/docker.env` dosyasından da verebilirsiniz. Dosyayı kaydettikten sonra kullandığınız Compose komutuyla uygulamayı yeniden başlatın. [Dağıtım komutları](architecture.md#docker-ile-ilk-kurulum) Panelde kaydedilen ayarlar önce gelir. Hesap e-postalarındaki bağlantılar için `WIREQUARRY_PUBLIC_URL` her iki durumda da dağıtım ortamından okunur. Bu adres, alıcıların erişebildiği bir HTTPS adresi olmalı.

```dotenv
WIREQUARRY_SMTP_HOST=relay.example.org
WIREQUARRY_SMTP_MODE=tls
WIREQUARRY_SMTP_PORT=465
WIREQUARRY_SMTP_FROM=wirequarry@example.org
WIREQUARRY_SMTP_USERNAME=wirequarry@example.org
WIREQUARRY_SMTP_PASSWORD=<SMTP sağlayıcınızın uygulama parolası>
WIREQUARRY_PUBLIC_URL=https://wirequarry.example.org
```

TLS için varsayılan port 465, zorunlu STARTTLS için 587’dir. Sunucu sertifikası doğrulanır. Özel bir CA kullanıyorsanız CA dosyasını container’a salt okunur bağlayın ve container içindeki yolunu `WIREQUARRY_SMTP_CA_FILE` ile belirtin. Özel ağdaki bir SMTP sunucusu için container’ın erişebildiği bir LAN adresi veya DNS adı kullanın. [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html)

Davet ve parola sıfırlama e-postaları, yönetici gönderimi başlattığında hesaptaki adrese profil dilinde gönderilir. Yönetici bağlantıyı güvenli bir kanaldan kendisi de paylaşabilir.

### Standartlar ve kapsam

| Konu | Mevcut uygulama |
| --- | --- |
| Hesap yaşam döngüsü | Yönetici ve kullanıcı rolleri, yakalama sahipliği, hesap oluşturma, düzenleme, askıya alma ve erişim kaldırma |
| Kimlik doğrulama | Argon2id, yaygın parola kontrolü, giriş denemesi sınırı, TOTP ve tek kullanımlık kurtarma kodları |
| Oturum işlemleri | Oturum iptali, parola değişiminden sonra yeniden giriş ve hassas yönetim işlemlerinde ek doğrulama |
| Denetim ve e-posta | Kullanıcı ve işleme göre filtrelenebilen denetim kayıtları, TLS üzerinden davet ve sıfırlama postası |
| Kurumsal entegrasyon | WebAuthn/FIDO2, OIDC/SAML, SCIM, SIEM aktarımı ve değiştirilemez denetim deposu için ek geliştirme gerekir. |

Kimlik doğrulama ve oturum referansları. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) · [NIST SP 800-63C-4](https://pages.nist.gov/800-63-4/sp800-63c.html) · [OWASP MFA rehberi](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) · [OWASP ASVS kimlik doğrulama](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md) · [OWASP ASVS oturum yönetimi](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x16-V7-Session-Management.md) · [OWASP ASVS denetim kayıtları](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)

## English

### Accounts and sessions

Search the user list by username, full name, email or organization. Combine filters under the column headings to narrow the results. Last sign-in dates use the browser’s local time. Date and count ranges include both endpoints. To include accounts with revoked access, select that option in the **Account status** filter.

Administrators can access all captures. Regular users can access their own uploads. Sessions last eight hours. The browser cookie uses `HttpOnly` and `SameSite=Strict`, with `Secure` on HTTPS connections.

- Open **Admin panel → Users** to create accounts or edit first name, last name, email, organization, country, position, and email language. Open a user’s details to see their last sign-in, active sessions, uploaded captures, and account history. Suspending the account signs the user out. The administrator retains access to the account’s captures after revoking access.
- A new user sets their first password with an invitation link. To reset a user’s password, generate a new link from the same screen. Confirm with your administrator password and a verification code if you use two-step verification. Each link works once and expires after 30 minutes. Generating a new link invalidates the previous one. Changing a password ends previous sessions.
- Open **Admin panel → Security → Password policy** and select **Edit**. The default is 15–128 characters. Set a minimum of 8–128 and a maximum of 64–128. You can require uppercase letters, lowercase letters, digits and special characters separately. Spaces do not count as special characters.
- Confirm changes with your admin password and verification code if enabled. The policy applies to new registrations, invitations, password resets and password changes. Existing passwords stay valid.
- Passwords can contain Unicode and spaces. WireQuarry checks common passwords against a local list and stores passwords with Argon2id. The list contains hashes of 6,000 unique entries from the SecLists xato-net dataset that meet the default length policy. [Dataset](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt) · [License](../backend/wirequarry/data/SecLists-LICENSE.txt)

### Two-step verification and audit log

- In **Account security**, connect a TOTP authenticator app using the QR code or setup key. Recovery codes are shown once and each code works once. You can end other browser sessions from the same screen.
- In **Admin panel → Security**, require or reset two-step verification for a user. A reset revokes the old authenticator key and recovery codes. The user sets it up again on their next sign-in.
- **Admin panel → Audit log** shows sign-ins, account actions, changes to two-step verification, recovery code use, and email activity. It omits passwords, authenticator keys, recovery codes, session cookies, and email links.

Keep `account-factor.key` in the application volume. It is needed to read encrypted authenticator records and SMTP passwords in PostgreSQL. Restrict access to the app user. Keep the key and the PostgreSQL backup in separate, access-controlled locations.

If the administrator loses access to their authenticator and recovery codes, add `--reset-mfa` to the local password recovery command. This sets a new password, ends active sessions, and requires the administrator to set up two-step verification again on the next sign-in. [Administrator password recovery](#recover-the-administrator-password)

### Recover the administrator password

From the project directory on the Docker host, use the helper below for a deployment created with `install.sh`. Reuse the original `COMPOSE_PROJECT_NAME` and `WIREQUARRY_INSTALL_ENV_FILE` if you set them during installation.

```sh
wq_compose() (
  project=${COMPOSE_PROJECT_NAME:-wirequarry}
  export WIREQUARRY_INSTALL_SECRETS="$PWD/.wirequarry/install/$project/secrets"
  export WIREQUARRY_INSTALL_APP_IMAGE="wirequarry:$project-app"
  export WIREQUARRY_INSTALL_POSTGRES_IMAGE="wirequarry:$project-postgres"
  env_file=${WIREQUARRY_INSTALL_ENV_FILE:-.env}
  if [ ! -f "$env_file" ] && [ -z "${WIREQUARRY_INSTALL_ENV_FILE:-}" ]; then
    env_file=/dev/null
  fi
  command docker compose -p "$project" --env-file "$env_file" \
    -f compose.yaml -f docker/compose.install.yaml "$@"
)
```

For an existing deployment that uses the base Compose file directly, use the helper below. Reuse your original Compose project name if you set one.

```sh
wq_compose() {
  docker compose --env-file .wirequarry/docker.env -f compose.yaml "$@"
}
```

For LAN HTTPS, add `-f docker/compose.lan.yaml` before `"$@"` in the helper. Then stop the application while PostgreSQL stays running, and enter the new password at the terminal prompt.

```sh
wq_compose stop app
wq_compose run --rm --no-deps app python -m wirequarry.accounts --reset-admin
wq_compose up -d --no-deps --wait app
```

### Public registration and email verification

Public registration is off on a new installation. Decide whether users must verify their email address before opening registration.

1. For verified registration, [configure SMTP](#email-and-smtp), set `WIREQUARRY_PUBLIC_URL` to an HTTPS address users can reach, and send a test email. WireQuarry requires both SMTP and the public URL to enable this mode.
2. Open **Admin panel → Security → Registration and sign-in protection → Edit settings**. Enable **Allow public registration** and choose whether to **Require email verification at sign-up**.
3. Enter your administrator password and, if two-step verification is enabled, your code. Save the settings.

**With verification enabled**, the sign-up form does not ask for a password. The email contains a single-use link valid for 30 minutes. Saving a valid password through that link creates the account and marks the address as verified. The user can then sign in.

The policy in effect when the password is saved applies. For example, if you raise the minimum length from 15 to 19 after sending the email, an 18-character password will be rejected. A failed password check leaves the link available for another attempt until it expires.

**With verification disabled**, users set a password on the sign-up form. WireQuarry creates the account immediately and records the email address as unverified.

**Pending links** are revoked when you turn off public registration or email verification. Turning the setting back on does not restore those links. Users with pending requests must sign up again. Existing accounts can still sign in.

An accepted request does not guarantee delivery. If the email is missing, check the spam folder, SMTP delivery logs, and pending request. If the link fails to open, check that the recipient can reach the public HTTPS address. Keep verification links and codes out of support tickets.

### Sign-in and registration CAPTCHA

Under **Admin panel → Security → Registration and sign-in protection**, set CAPTCHA to off, sign-in only, registration only, or both. Public registration starts disabled. If you open registration, you can decide separately whether to require email verification. Save with your administrator password and, when enabled, your two-step verification code.

WireQuarry serves the built-in CAPTCHA itself. Each challenge works once, on the form that requested it, and expires after three minutes. The server limits how often a client can request or submit challenges. Use HTTPS or a local `localhost` address for browser cryptography.

### Email and SMTP

1. Open **Admin panel → Email / SMTP** and enter the server, port, TLS mode, and sender address. Add a sender name and SMTP credentials if needed. Re-enter the password when changing the server, port, TLS mode, or username. The saved SMTP password is encrypted.
2. Confirm **Save SMTP settings** with the administrator password and, when enabled, a verification code.
3. Send a test email and check the recipient’s mailbox. The panel suggests the administrator’s address and accepts another test recipient. Sending a test uses the same verification as saving settings.

You can also set SMTP options at deployment in `.wirequarry/docker.env`. After saving the file, run the Compose command for your deployment again. [Deployment commands](architecture.md#first-docker-setup) Settings saved in the admin panel take precedence. In both cases, the system reads `WIREQUARRY_PUBLIC_URL` from the deployment environment for account links. Use an HTTPS address recipients can reach.

```dotenv
WIREQUARRY_SMTP_HOST=relay.example.org
WIREQUARRY_SMTP_MODE=tls
WIREQUARRY_SMTP_PORT=465
WIREQUARRY_SMTP_FROM=wirequarry@example.org
WIREQUARRY_SMTP_USERNAME=wirequarry@example.org
WIREQUARRY_SMTP_PASSWORD=<application password from your SMTP provider>
WIREQUARRY_PUBLIC_URL=https://wirequarry.example.org
```

The default ports are 465 for TLS and 587 for required STARTTLS. The app verifies the server certificate. To use a private CA, mount the CA file read-only and set `WIREQUARRY_SMTP_CA_FILE` to its path inside the container. For a private relay, use a LAN address or DNS name the container can reach. [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html)

When the administrator sends an invitation or password reset email, WireQuarry uses the address and language in the user profile. The administrator can also share the link over a secure channel.

### Standards and scope

| Area | Current implementation |
| --- | --- |
| Account lifecycle | Administrator and user roles, capture ownership, account creation, editing, suspension, and access removal |
| Authentication | Argon2id, common-password screening, sign-in rate limits, TOTP, and single-use recovery codes |
| Sessions | Session revocation, sign-in after a password change, and additional verification for sensitive administrative actions |
| Auditing and email | Audit logs with user and action filters, plus invitations and password resets over TLS |
| Enterprise integration | WebAuthn/FIDO2, OIDC/SAML, SCIM, SIEM export, and immutable audit storage require additional work. |

Authentication and session references. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) · [NIST SP 800-63C-4](https://pages.nist.gov/800-63-4/sp800-63c.html) · [OWASP MFA guide](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) · [OWASP ASVS authentication](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md) · [OWASP ASVS session management](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x16-V7-Session-Management.md) · [OWASP ASVS security logging](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
