# WireQuarry · Kullanım kılavuzu / User guide

[Türkçe](#türkçe) · [English](#english) · [Proje özeti / Project overview](../README.md)

## Türkçe

Bir ağ olayını incelerken önce yakalamanın nereden ve ne zaman alındığını belirleyin. WireQuarry’de alarm, cihaz veya alan adı üzerinden ilgili akışı bulup paket numarasına ve yakalanan baytlara ulaşabilirsiniz.

[Başlangıç](#docker-ile-çalıştırma) · [Hesaplar](#hesaplar-ve-yakalama-erişimi) · [Yakalamalar](#yakalama-yönetimi) · [Trafik ve cihazlar](#sütun-filtreleri) · [HTTP / HTTPS](#dil-ve-http-inceleme) · [Alarmlar](#paket-baytları-ve-alarmlar) · [Hassas veriler](#hassas-veri-bulguları) · [Vakalar](#yakalama-incelemeleri) · [Testler](#testler)

### Docker ile çalıştırma

Yeni Docker kurulumunda proje dizininden `./docker/install.sh up` ile servisleri başlatın. `./docker/install.sh code` ile tek kullanımlık kodu alın ve [WireQuarry’yi](http://127.0.0.1:8765/) açıp yönetici hesabınızı oluşturun. Farklı port için `WIREQUARRY_PORT=8767 ./docker/install.sh up` kullanın. [Kurulum ve LAN erişimi](architecture.md#docker-ile-ilk-kurulum)

Bayrak menüsünden dili değiştirebilirsiniz. İlk girişteki karşılama penceresinden sayfa turunu başlatın. **Tekrar gösterme** seçeneğini seçerseniz WireQuarry bu tercihi hesabınızda hatırlar. Üst çubuktaki pusula düğmesi sayfanın turunu istediğiniz zaman açar. Sol menüdeki **İnceleme** grubu, **Ağ incelemesi** ve **Analiz çalışma alanı** sayfalarına götürür.

Servisleri durdurmak için `./docker/install.sh stop` kullanın.

### Depolama ve dağıtım

Hesaplar, yakalama bilgileri, paket ve akış indeksleri, kurallar, inceleme durumları ve vakalar PostgreSQL’de tutulur. Uygulama volume’unda ise HEX ve dışa aktarım için gerekli ham `.frames` dosyaları, kütüphane önbelleği ve MAC adresi ile cihaz adı arşivi bulunur. `mac-addresses.sqlite3` arşivi kimlik bilgilerini yakalama geçmişinden bağımsız tutar. İki container verilerini ayrı kalıcı volume’larda saklar. [Mimari ve dağıtım](architecture.md#türkçe)

### Hesaplar ve yakalama erişimi

Yönetici tüm gerçek yakalamaları görebilir. Kullanıcı kendi yüklediği yakalamaları, paket baytlarını, akışları, alarmları ve bulguları inceleyebilir ve dışa aktarabilir. Cihaz adları, tür atamaları ve kayıtlı filtreler hesaba bağlıdır. İlk yükseltmede sahipsiz eski yakalamalar yöneticiye atanır. Yönetici alarm ve yakalama kurallarını, cihaz türü kataloğunu ve kütüphane güncellemelerini yönetir. Kullanıcılar etkin kurallarla kendi yakalamalarını analiz edebilir.

**Yönetim paneli → Kullanıcılar** bölümünde son başarılı giriş, aktif oturum, tamamlanan gerçek yakalama ve paket sayısı görünür. Bir yakalamanın paket listesini kullanıcı ayrıntısından açabilirsiniz. Örnek yakalamalar kullanıcı istatistiklerinin dışında tutulur. Erişimi kaldırılan hesapları durum filtresiyle görebilirsiniz. Aynı kullanıcı adıyla açılan yeni hesap yeni bir kimlik alır. [Davet, parola, iki adımlı doğrulama ve SMTP](account-security.md#türkçe)

Yönetici parolasını Docker sunucusundan sıfırlayabilirsiniz. Kurulum türünüze uygun komutları kullanın. [Yönetici parolasını kurtarma](account-security.md#yönetici-parolasını-kurtarma)

#### Kullanıcıları filtreleme

**Kullanıcı ara** alanı kullanıcı adı, ad soyad, e-posta ve kurum içinde arama yapar. Aramayı aşağıdaki sütun filtreleriyle daraltabilirsiniz.

| Sütun | Filtre ve örnek |
| --- | --- |
| Kullanıcı adı, Ad soyad, E-posta | Metnin bir bölümünü girin. Örneğin E-posta sütununda `@example.org` arayın. |
| Rol, Hesap durumu | Bir veya birkaç seçenek işaretleyin. Örneğin **Kullanıcı** rolüyle **Askıda** durumunu birlikte seçin. |
| Son başarılı giriş | Tarayıcınızın yerel saatine göre tarih aralığı seçin veya **Hiç giriş yapmamış** seçeneğini işaretleyin. |
| Yakalamalar, Yüklenen paketler, Etkin oturumlar | Alt sınır, üst sınır veya ikisini girin. Örneğin açık oturumu bulunan hesapları görmek için **Etkin oturumlar → En az** alanına `1` yazın. |

Aralıkların iki ucu da dahildir. Tam eşleşme için iki sınıra aynı değeri girin. Aynı sütundaki seçeneklerden herhangi birinin, farklı sütunlardaki koşulların ise tümünün sağlanması gerekir. Filtre değişince liste ilk sayfaya döner. Profilden listeye döndüğünüzde seçimler korunur. Tek filtreyi yanındaki × düğmesiyle, tümünü **Tüm filtreleri temizle** ile kaldırın.

#### Kayıt ve parola seçimi

Giriş ekranında **Kayıt ol** görünüyorsa herkese açık kayıt etkindir. Formda parola alanı varsa parolanızı belirleyip **Hesap oluştur** düğmesine basın. **Doğrulama bağlantısı gönder** görünüyorsa e-postadaki bağlantıyı 30 dakika içinde açın. Ekrandaki kurallara uygun parolayı iki kez girin, **Parolayı kaydet** düğmesine basın ve oturum açın.

Yönetici, **Yönetim paneli → Güvenlik → Parola politikası → Düzenle** yolundan uzunluk sınırlarını ve zorunlu karakter türlerini değiştirebilir. Yeni kurallar daha önce gönderilmiş bağlantılarda da parola kaydedilirken geçerlidir. Mevcut parolalar geçerliliğini korur. [Kayıt ve e-posta ayarları](account-security.md#herkese-açık-kayıt-ve-e-posta-doğrulaması)

#### API ile oturum açma

1. `GET /auth/registration` yanıtındaki `captcha_mode` değerini kontrol edin. `login` veya `both` ise girişte CAPTCHA gerekir. Yerleşik CAPTCHA için `GET /auth/captcha?action=login` ile doğrulamayı başlatın ve istemcinin ürettiği sonucu `captcha_token` alanında gönderin.
2. `POST /auth/login` isteğinin JSON gövdesine `username`, `password` ve gerekiyorsa `captcha_token` ekleyin. Girişte ve veri değiştiren isteklerde `X-WireQuarry-Request: 1` başlığını gönderin. `Origin` gönderiyorsanız uygulamanın protokolü, alan adı ve portuyla eşleşmelidir.
3. İki adımlı doğrulama etkinse `code` alanına doğrulama uygulamasındaki kodu veya kullanılmamış bir kurtarma kodunu girin. Sunucu `403` ile ikinci kodu isterse giriş isteğini kodla tekrarlayın. CAPTCHA etkinse her denemede yeni bir doğrulama gerekir.
4. Başarılı yanıttaki oturum çerezini sonraki isteklerde kullanın. `429` alırsanız `Retry-After` başlığında belirtilen süreyi bekleyin.

### Yakalama yönetimi

1. Üst çubuktan PCAP veya PCAPNG içe aktarın. Dosya başına sınır 5 GiB. Hesabınızda gerçek yakalama yoksa ilk kullanımda sentetik bir örnek hazırlanır. İçe aktarma sonrasında önceden oluşturulan örnek erişilebilir kalır.
2. **Yakalamalar** sayfasında dosya adı, içe aktarma zamanı ve sunucunun gördüğü kaynak IP yer alır. Eski kayıtlarda IP bilinmiyor olarak gösterilebilir. Docker Desktop’ta adres ağ köprüsüne ait olabilir.
3. Gizlediğiniz yakalama üst seçim menüsünden çıkar. **Yakalamalar** sayfasından yeniden görünür yapabilirsiniz. **Paketi gizle** ile paketi listeden ve dışa aktarımdan çıkarabilirsiniz. Ham paket ve analiz kayıtları saklanır. Paketi geri getirmek için **Yakalamalar → Gizli paketler** bölümünü açın.

**Dışa aktar** seçeneği açık tabloya göre çalışır. Akışlarda risk ve bulgu filtrelerine uyan akışların paketlerini, cihazlarda eşleşen cihazların gönderdiği veya aldığı paketleri indirir. Alarm listesinde kanıt paketlerini, alarm ayrıntısında ise ilgili akışın filtrelenmiş paketlerini alırsınız. İndirmeden önce önizlemedeki paket sayısını kontrol edin.

**Bulgu var** rozetine tıklayarak paketin veya akışın bulgularını açın. Akışta maskeli bir değere tıkladığınızda ilgili paket ve HEX konumu açılır. Pencereleri kapattığınızda aynı listeye dönersiniz.

HTTP / HTTPS ekranında **Dışa aktar** varsayılan olarak filtrelenmiş kayıtları CSV veya JSON biçiminde indirir. **Kayıtlara bağlı paketler** seçeneği, aynı bağlantıdaki diğer işlemleri dışarıda tutmak için trafiği yeniden ayrıştırır. Eşleşmesi doğrulanamayan kayıtlar önizlemede belirtilir. **Yakalamanın tamamı** liste filtrelerini kaldırır. Gizli trafik için ayrı seçim gerekir.

**Kayıtlı filtreler** bölümünde filtreyi adlandırın. Yalnızca bu dosyada kullanmak için **Yalnızca bu yakalama** seçeneğini işaretleyin. Cihazlar MAC adresi üzerinden eşleştirilir. Kalem simgesiyle adı veya filtre koşullarını güncelleyebilirsiniz.

JSON, CSV, PCAP, PCAPNG ve PDF çıktıları desteklenir. Birden fazla bağlantı türü içeren yakalamalarda paket dosyası için PCAPNG kullanın. Paket tablosu filtreleri paket dışa aktarımına da uygulanır.

### Sütun filtreleri

Sütun filtresini ilgili başlığın hemen altından açın. Tabloyu yatay kaydırdığınızda filtre de sütunla birlikte kayar. Birkaç sütuna filtre eklerseniz tabloda tüm koşulları karşılayan kayıtlar kalır. Genel arama tablodaki tüm sütunları kapsar. Örneğin zaman sütununda `15:30:00` aratabilirsiniz. Trafik tablolarında sayfa başına 50, 100, 200, 500 veya 1.000 satır seçebilirsiniz.

**Paket listesi**, **Akışlar**, **HTTP / HTTPS**, **Alarmlar**, **Protokol detayı** ve **Hassas veri bulguları** sayfalarında birden fazla cihaz seçilebilir. Ortak trafik sayfaları arasında cihaz seçimi korunur. **Cihazları filtrele** penceresinde ad, IP veya MAC ile arayabilir, sonuçları sayfalayabilir ve en fazla 40 cihazı tek tek seçebilirsiniz. **Tüm cihazları seç** tüm tanımlı cihazları kapsar. Bu seçimden istediğiniz cihazları çıkarabilirsiniz. Filtre seçilen cihazlardan herhangi birinin kaynak veya hedef olduğu kayıtları getirir. HTTP/TLS için akış uçları, alarmlar için kanıt paketinin uçları kullanılır. **Tüm protokoller** protokol filtresini temizler.

**Kaynak cihaz** ve **Hedef cihaz** sütunları el ile girilen adı, varsa gözlenen host adını, ardından IP veya MAC adresini gösterir. Adı tıklayarak cihaz ayrıntısını açabilirsiniz. **Cihaz paketlerini göster**, seçili protokole göre gönderilen ve alınan paketleri aynı panelde listeler. **Cihaz akışlarını göster** cihaz filtresiyle Akışlar sayfasını açar.

Paket numarasını seçtiğinizde ayrıntı sağda açılır. Bir kanıt penceresinin içindeyseniz paket ayrı bir pencerede açılır. HEX’i ve ardından paketi kapattığınızda önceki tablo, filtre ve sayfa korunur. **Akış paketlerini göster** bağlantının tamamını, HTTP / HTTPS’te **İlgili paketleri göster** seçilen işlemi listeler. İşlem ayrıştırılamazsa akışın gösterildiği belirtilir. Tam tabloya geçmek için **Paket listesinde aç** veya **Akışı paket listesinde aç** seçeneğini kullanın.

**Akışlar** sayfasındaki **Risk düzeyi** filtresinden birden fazla düzey seçebilirsiniz. **Akışlar** ve **Paket listesi** tablolarında **Hassas veri** filtresi **Bulgu var** ve **Bulgu yok** seçeneklerini sunar. Bulgulu satırlar vurgulanır. Filtre ve akış ayrıntısı yanlış pozitifleri dışarıda bırakır. Bu kayıtları **Hassas veri bulguları** sayfasında inceleyebilirsiniz. Filtreyi kullanmadan önce yakalamayı tarayın. Paket listesindeki **Bulgu var** rozeti, ilgili paketin bulgularını açar.

### IoT incelemesi

**Cihazlar → IoT incelemesi** seçili yakalamanın görünür paketlerini okur. Mevcut PCAP’i tekrar yüklemeniz gerekmez. Cihaz adına veya MAC adresine tıklayın. Aynı MAC filtresiyle paketleri, akışları, OTA zaman çizelgesini ve bulguları inceleyebilirsiniz. Filtreyi temizlemek için MAC etiketine tıklayın.

- **Kapsam** bölümünde unicast gönderen farklı MAC adreslerinin sayısını ve kesik paketleri kontrol edin. Anahtarlamalı bir ağda tek noktadan alınan kayıtta diğer istemcilerin internet bağlantıları görünmeyebilir. Birden fazla kaynak görülmesi de tam kapsama garantisi vermez.
- **Trafik türü** Ethernet hedefinden belirlenir. ARP hedef donanım alanı boş olsa bile Ethernet yayını sayılır. Ethernet başlığı olmayan paketler bilinmiyor grubundadır. Akışlarda sayaçlar ve bayt toplamı filtreye uyan paketleri kapsar.
- **Cihazlar** DHCP, mDNS, üretici ve yerel duyuru kanıtlarını birlikte gösterir. Manuel ad ve tür önceliklidir. Tuya 55AA ve 6699, TP-Link UDP 20002 yanıtları, Xiaomi miIO ve SSDP için tanınan biçimler incelenir. Protokol etiketi ürün modelini veya yazılım sürümünü doğrulamaz.
- **OTA zaman çizelgesi** DHCP mesajlarını, keşif duyurularını, biçim değişikliklerini ve olası HTTP güncelleme isteklerini gösterir. Aynı tip duyurular arasında en az 30 saniye varsa süre ve önceki paket gösterilir. Bu aralık cihazın kapalı kaldığı süreyi ölçmez. Paket numarasıyla HEX görünümüne, eşleşen HTTP yanıtında **Dosyalar** ile içerik ve SHA-256 bilgisine ulaşın. HTTPS yükü çözümlenmez. Dosyanın indirilmesi kurulum sonucunu kanıtlamaz.
- **Bulgu doğrulama** mevcut bulguları alan adı, değer biçimi ve protokole göre değerlendirir. Kimlik, özet ve olası şifreli alanları ayrıca inceleyin. Bu görünüm maskeyi açmaz ve inceleme durumunu değiştirmez.

### İlişki ağında zamanı oynatma

**Zaman aralığı** ile başlangıç ve bitişi seçin. Grafiğin üstündeki saatler bu aralığı tarayıcınızın yerel saatinde, milisaniye hassasiyetinde gösterir. Çubuk, seçimin yakalama içindeki yerini gösterir.

**Zamanı oynat**, yakalamayı 20 eşit aralıkta ilerletir. Bitiş saati yakalamanın sonundan önceyse oynatma o saatten başlar. **Zamanı duraklat** ile mevcut bağlantıları inceleyebilirsiniz. Zaman filtresini açmak da oynatmayı duraklatır. Filtreyi temizlediğinizde yakalamanın tamamı görünür.

### TCP akışı ve protokol alanları

#### Akışı takip etme ve grafikleri okuma

1. **Akışlar** tablosundan bir TCP akışı seçin. **TCP akışını takip et** penceresinde iki uç arasındaki yönü ve **Metin** ya da **HEX** görünümünü seçin. Eksik sıra aralıkları ve çelişen segmentler işaretlenir. Bilinen hassas baytlar maskelenir. Kaynak paket düğmeleri ilgili paketin ayrıntısını açar.
2. **TCP akış grafikleri** penceresinde ölçümü seçin. **Göreli sıra numarası**, akışın zaman içindeki ilerlemesini gösterir. **Aktarım hızı**, ölçüm aralığında ilk kez görülen baytları saniye başına hesaplar. **Yeniden iletilen baytlar** daha önce görülen sıra aralıklarına denk gelen baytları gösterir. **Gidiş dönüş süresi**, yakalamada güvenilir biçimde eşleştirilebilen TCP ACK örneklerinden hesaplanır.
3. Grafikte bir noktaya tıklayın veya **Kaynak paket** listesinden seçim yapın. Ardından paket numarasını açın. Sıra ve hız grafiklerinin zaman ekseni yakalamadaki paket zaman damgalarına dayanır.

![TCP akış grafikleri penceresinde iki yönün göreli sıra numaraları ve seçili kaynak paket](screenshots/tcp-stream-graphs-tr.png)

*Göreli sıra numarası grafiğinde iki yön ayrı işaretlenir. Seçilen noktanın paketi grafiğin altında görünür.*

Akış incelemesi en fazla 12.000 paket veya 24 MiB yakalanmış veri okur. Metin ve HEX önizlemesi yön başına 64 KiB gösterir.

#### Protokol alanlarını filtreleme ve çözümleme

**Paket listesi** veya **Protokol detayı** ekranında **TCP bayrakları** için `SYN + ACK`, **HTTP yöntemi** ve **HTTP durum kodu** için `POST` ile `204`, **DNS sorgu türü** için `AAAA` veya `28` yazın. HTTP yöntemi ve durum kodu aynı işleme uygulanır. Paket tablosu, o işlemin başlık zaman damgalarıyla eşleşen paketleri gösterir. DNS sorgu türü, tek pakette tamamlanan DNS soru kayıtlarından alınır. Protokol alanı filtreleri diğer etkin filtrelerle birlikte çalışır ve paket dışa aktarmaya uygulanır.

Standart dışı porttaki trafiği incelemek için **Akışlar → Akış ayrıntısı → Protokol olarak çözümle** yolunu izleyin. Örneğin **HTTP** protokolünü ve **Yakalamadaki bağlantı noktası** kapsamını seçip `9001` yazın. **Çözümle** ile HTTP yöntemini, yanıt kodunu ve kaynak paketleri görün. Port kapsamı aynı taşıma protokolünde en fazla 20 akışı inceler. HTTP ve TLS için TCP, DNS için TCP veya UDP kullanılabilir. TLS önizlemesi ClientHello ile sınırlıdır. Çözümleme sonucu önizleme olarak gösterilir.

### FTP ve TFTP dosyaları

FTP kontrol akışı veya TFTP istek akışı için **Akışlar → Akış ayrıntısı → Aktarılan dosyalar** yolunu izleyin. FTP’de ikili `TYPE I` modundaki `RETR` ve `STOR`, TFTP’de `octet` modundaki `RRQ` ve `WRQ` desteklenir.

1. Dosya kartında **Yön**, **Durum**, **Boyut** ve **SHA-256** alanlarını kontrol edin.
2. **Kaynak paketler** listesinden aktarımın kontrol ve veri paketlerini açın.
3. **Dosyayı indir** ile doğrulanmış aktarımı kaydedin. İndirme sırasında SHA-256 yeniden karşılaştırılır.

![FTP ikili aktarımında tamamlanma durumu, SHA-256, kaynak paketler ve indirme düğmesi](screenshots/ftp-file-extraction-tr.png)

FTP ve TFTP’de dosya başına sınır 16 MiB’dir. İndirme için aktarımın tamamı görünür ve tutarlı olmalıdır. Şifreli veya kaldığı yerden sürdürülen FTP aktarımları ile blok numarası taşan TFTP aktarımları destek kapsamı dışındadır.

### Dil ve HTTP inceleme

Bayrak menüsüyle Türkçe ve İngilizce arasında geçiş yapabilirsiniz. Seçim tarayıcıda saklanır ve PDF dilini belirler. Yerleşik alarm adları ve açıklamaları seçilen dilde görünür. Manuel kural adları kaydedilen metinle gösterilir.

**HTTP / HTTPS** tablosunda şifresiz işlemler için **HTTP** düğmesini seçin ve bir satır açın. Panel, yakalanan istek ve yanıtın başlangıç satırlarını, başlıklarını, gövde boyutunu ve ilk 512 baytlık metin önizlemesini gösterir. Authorization, Proxy-Authorization, Cookie ve Set-Cookie değerleri maskelenir. TLS ayrıntıları, yakalamada görülebilen el sıkışma bilgilerini ve SNI alanını kullanır. Eski içe aktarmalarda önceki sürümün saklayabildiği alanlar yer alır.

| Filtre | Nasıl çalışır |
| --- | --- |
| **Sunucuları filtrele** | Geçerli yakalamadaki HTTP Host/URL ve TLS sunucu adlarını listeler. Ad bulunamadığında, akıştan sunucu ucu belirlenebiliyorsa IP adresi kullanılır. |
| **Hassas veri** | **Bulgu var**, yalnızca ilgili HTTP isteğinin, yanıtının veya TLS kaydının paketlerinde bulgu varsa işlemi gösterir. **Bulgu yok**, görünür paketlerinde bulgu olmayan işlemleri listeler. Görünür paketle eşleştirilemeyen işlemler yalnızca bulgu filtresi kaldırıldığında görünür. Aynı alan adındaki diğer işlemler ve yanlış pozitifler sayılmaz. |
| **Yöntemleri filtrele** | Yakalamadaki `GET`, `POST` ve diğer yöntemleri listeler. Şifreli bağlantılar `TLS` seçeneğiyle kapsanır. |
| **İstek eşleşmesi** | Şifresiz HTTP’de URL kuralının eşleştiği istekleri gösterir. |
| **Alan adı eşleşmesi** | HTTP sunucu adı veya görülebilen TLS SNI üzerinden eşleşir. |

Sunucu ve yöntem filtrelerinde birden fazla değer seçip tüm seçimin içinden istemediklerinizi çıkarabilirsiniz. Filtreler birlikte uygulanır. İşlem ayrıntısında etiketin kaynağı ve eşleşen kural yer alır. Eşleştirme, pasif yakalamadaki kanıtla desteklenen kural sözdizimini kullanır.

**Ayrıntı** düğmesi alan adına ait paketleri ve HTTP/HTTPS kayıtlarını ayrı sekmelerde açar. **Cihazları filtrele** ve **Sunucuları filtrele** seçimleri iki sekmeye birden uygulanır. Buradaki sunucu seçenekleri, akıştan ayırt edilen IP adresleridir. Sunucu filtresi etkinken DNS sorguları kapsam dışında kalır. **İlişki ağını görüntüle** seçilen cihazlarla alan adı arasındaki ilişkileri açar. DNS bağlantısı, sorguyu gönderen cihazdan çizilir. Alan adı ayrıntısını yeniden açtığınızda filtreler ve açık sekme, **HTTP / HTTPS** listesine döndüğünüzde liste filtreleri ve sayfa konumu korunur.

**Paketlerde görülme** sayısı alan adını HTTP başlığı, TLS SNI veya DNS sorgusu olarak içeren paketleri gösterir. Her paket bir kez sayılır. Parçalı HTTP/TLS başlığı, ayrıştırmanın tamamlandığı pakete bağlanır. Ayrıntıda protokollere göre sayıları görebilirsiniz.

### HTTP trafiğinden dosya çıkarma

**HTTP / HTTPS** tablosunda bir şifresiz HTTP kaydını seçip **Dosyalar** düğmesine tıklayın. Alan adı ayrıntısındaki HTTP kaydından da aynı pencereyi açabilirsiniz.

1. Dosya adını, sunucunun bildirdiği içerik türünü, boyutu ve SHA-256 özetini kontrol edin.
2. **Kaynak paketler** satırındaki numaralardan paket ve HEX görünümünü açın. Toplam paket sayısı gösterilir ve ilk 32 kaynak pakete bağlantı verilir.
3. **Dosyayı indir** ile gövdeyi ek olarak kaydedin. İndirme öncesinde SHA-256 tekrar kontrol edilir. Yakalamanın yeniden yüklenmesi gerekmez.

| Durum | İndirme |
| --- | --- |
| Tam HTTP/1.0 veya HTTP/1.1 yanıtı | Sabit uzunluk, `chunked` ve TCP FIN ile doğrulanan bağlantı kapanışı desteklenir. |
| Sıkıştırılmış içerik | `Content-Encoding` korunur ve dosya adına `.encoded` eklenir. Parçalı aktarımın çerçeve baytları dosyaya dahil edilmez. |
| Eksik, tutarsız veya gizli paket ya da isteği yakalanmamış yanıt | Dosya indirmeye açılmaz. Pencere ilgili durumu gösterir. |
| Gövdesiz yanıt, şifreli TLS veya HTTP `206` bayt aralığı | Dosya indirmeye açılmaz. |
| Büyük dosya veya akış | Sınırlar dosya başına 32 MiB ve akış taraması başına 100.000 paket veya 128 MiB yakalanmış bayttır. |

#### HTTP ile yüklenen dosyalar

1. **HTTP / HTTPS** tablosundan şifresiz HTTP/1.0 veya HTTP/1.1 `multipart/form-data` isteğini seçin. **Dosyalar → Yüklenen dosyalar** sekmesini açın.
2. Dosya listesinden bir parça seçip adını, boyutunu, SHA-256 özetini ve kaynak paketleri kontrol edin. Aynı adlı dosyalar formdaki konumlarına göre ayrı ayrı listelenir. Liste dosya parçalarını içerir.
3. **Dosyayı indir** ile seçili dosyayı kaydedin. Tam bir istek, sunucunun yanıtı yakalamada bulunmasa da işlenir. `chunked` aktarım da desteklenir.

![HTTP Yüklenen dosyalar sekmesinde seçili multipart dosyası, boyutu, SHA-256 ve kaynak paketleri](screenshots/http-multipart-extraction-tr.png)

Form başına sınır 64 MiB, 256 parça ve 64 dosyadır. Dosya başına sınır 32 MiB’dir. İndirme için isteğin kapanış sınırı dahil tamamının yakalanması gerekir. İç içe multipart ve içerik kodlaması uygulanmış istek gövdeleri destek kapsamı dışındadır.

Dosyalar tarayıcıda ek olarak indirilir. Ham yanıt gövdesi hassas veri veya zararlı içerik barındırabilir. İndirme, yakalamaya erişimi olan oturumlara açıktır.


#### Reklam, takip ve alan adı kategorileri

Ana sayfadaki **Web trafik kategorileri** kartı etiketlenen kayıtları sayar. Bir kayıt birden çok kategoriye girebilir. Bir kategoriye tıkladığınızda HTTP/HTTPS listesi o etiketle açılır.

| Kaynak | Kullanım |
| --- | --- |
| [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry#services-metadata) | Alışveriş, yayın, mesajlaşma ve oyun gibi web hizmetleri ile DNS güvenlik listelerinin kaynağı. |
| [UT1 · Université Toulouse Capitole](https://dsi.ut-capitole.fr/blacklists/) | Alışveriş, haber, yayın, sosyal ağ, bankacılık, sohbet, oyun, eğitim oyunları, webmail ve VPN. [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). |
| [AdGuard Base ve Tracking Protection](https://adguard.com/kb/general/ad-filtering/adguard-filters/) | Reklam ve takip için istek ve alan adı eşleşmeleri. |
| [v2fly Domain List Community](https://github.com/v2fly/domain-list-community) | MIT lisanslı listeden desteklenen servis ve kategori kurallarını alır. İndirilen dosyanın SHA-256 özeti doğrulanır. |
| [Curlie](https://curlie.org/docs/en/rdf.html) | Ana sayfa kayıtlarını Türkçe ve İngilizce dizin dallarıyla eşleştirir. Birden fazla farklı kategori çıkarsa etiketi atlar. Arşiv yaklaşık 170 MiB. [CC BY 3.0](https://curlie.org/docs/en/license.html). |
| [TRABİS](https://www.trabis.gov.tr/content/gerekliBelgeler) | `gov.tr` altındaki adreslere Kamu etiketi ekler. Yerel kuraldır ve indirme gerektirmez. |

Kuruluma özel kaynaklar için veri dizinindeki isteğe bağlı `reviewed-domains.json` dosyasına her kayıt için `["example.org", "education", "Kaynak adı", "https://example.org/"]` biçiminde bir dizi ekleyin. Dosyanın tamamı bir JSON dizisidir. Sunucu başladığında yüklenir. Kaynak bilgileri kullanıcılara gösterildiğinden yalnızca herkese açık referanslar kullanın.

UT1, Curlie ve V2Fly indirmeleri varsayılan olarak kapalıdır. Her birini ayrı açabilirsiniz. Eski UT1 önbelleği yeni indirme tamamlanana kadar kullanılabilir. Liste içeriği değiştiğinde WireQuarry mevcut yakalamaları otomatik olarak yeniden sınıflandırır. PCAP dosyasını tekrar yüklemeniz gerekmez.

Yönetici, ilerleme çubuğunda tamamlanan yakalamaları ve işlenen HTTP/HTTPS kayıtlarını toplamlarıyla birlikte görür. Standart kullanıcı yalnızca seçili yakalamanın ilerlemesini görür. Kayıt sayısı eşleşme bulunmayan istekleri de kapsar. Son sonuçlar kaydedilene kadar çubuk %100’e ulaşmaz. Bir yakalama işlenemezse önceki etiketleri korunur ve kartta hata gösterilir. Açık HTTP/HTTPS tablosu, ilgili yakalamanın sonuçları kaydedilince kendiliğinden yenilenir.

**Yönetim paneli → Kütüphaneler** ekranında **Kaynak URL** bağlantılarını ve son kontrol zamanlarını görebilirsiniz. DNS güvenliği, HTTP/HTTPS reklam ve takip kuralları ve alan adı kategorilerinin **Dış kaynaktan indir** ayarını ayrı ayrı yönetebilirsiniz. Karttaki **Güncelle** yalnızca o kütüphaneyi sıraya alır. Sıra, indirme ilerlemesi ve sonuç kartta görünür. Diğer kartlardan da güncelleme başlatabilirsiniz. Üstteki **Kütüphaneleri güncelle** indirmesi açık olan tüm listeleri yeniler. Kapattığınız listelerin önceki kopyaları yerel eşleştirmede kullanılmaya devam eder. İndirme sürerken kapatırsanız ayar, ilgili indirme tamamlandığında kaydedildi olarak döner.

### Paket baytları ve alarmlar

Alarmın önem derecesini inceleme sırasını belirlemek için kullanın. Kural adını, akışı ve kanıt paketini birlikte okuyun. Bir bulguyu aktarırken yakalama adını, paket numarasını ve zaman damgasını not edin. Bayt düzeyinde kanıt gerekiyorsa HEX ofsetini de ekleyin.

#### Paket ayrıntısı ve HEX

Paket ayrıntısında kaynak ve hedef cihazla IP bilgileri yer alır. **Akış paketlerini göster** düğmesinin altındaki **HEX görünümü**, saklanan baytları ayrı pencerede açar. Önizleme ilk 1 KiB’ı gösterir. **Paketin tamamını göster** ile kalan baytlara ulaşabilirsiniz. 64 KiB’tan büyük paketlerde aynı pencereden bölümler arasında geçebilirsiniz. Pakette hassas veri bulgusu varsa tek düğme ilgili bulguları listeler.

#### Alarm inceleme

**DHCP ayrıntıları** kaynak cihazı, MAC adresini, mesaj türünü ve paketteki kaynak IP’yi gösterir. Talep edilen IP, DHCP seçeneği 50’den alınır. Önceki hostname bağlantısı aynı yakalamada aynı istemci MAC’i için ad içeren son görünür Discover veya Request paketini açar. Eksik alanlar boş çizgiyle gösterilir.

Her alarmın 16 haneli, benzersiz bir numarası vardır. Bir alarmı bulmak için ilgili yakalamayı açın ve numarayı arama kutusuna veya **Alarm numarası** filtresine yapıştırın. Durum değişse de numara korunur. Gizlenen alarmlar için durum filtresine gizli kayıtları da ekleyin. Kural kodu birden fazla alarmda aynı olabilir.

Alarmlar kritik, yüksek, orta ve düşük önem sırasıyla listelenir. Aynı önem düzeyinde en yeni alarm üstte yer alır. Satıra tıklamak seçer. **Ayrıntı** düğmesi ilgili akışın paketlerini sütun filtreleri, arama ve sayfalamayla açar. İki cihaz tanımlanmışsa aralarındaki bağlantı gösterilir. **Alarmlara dön** liste filtrelerini korur.

- Yeni bir alarmın ayrıntısını açmak durumu **Görüldü** olarak kaydeder. **Yeni** ve **Görüldü** alarmlar incelemeye alınabilir. İncelemedeki alarm **Yanlış pozitif** veya **Kapalı** olarak işaretlenebilir. Yalnızca kapalı alarm gizlenebilir. Yeniden görünür yaptığınız alarm kapalı kalır.
- Satır ve başlık kutusu açık sayfada çalışır. **Filtreye uyan tüm alarmları seç** diğer sayfaları da kapsar. Filtre değişmedikçe bu seçim korunur. Toplu işlemde sunucu eşleşen kayıtları ve uygun durum geçişlerini yeniden denetler.
- Alarm ayrıntısı kuraldan gelen **Açıklama**, **Etki** ve **Çözüm** metinlerini gösterir. **Alarm kuralları → Düzenle** üzerinden her dili ayrı kaydedebilirsiniz. Manuel kurallarda üç alan da isteğe bağlıdır. Seçili dilde boş olan alan **Eklenmemiş** görünür. Önceden ortak gösterilen manuel metinler iki dilde korunur. Değişiklikler mevcut alarm ayrıntılarına da yansır.

#### Alarm kuralları ve yeniden analiz

**Alarmlar → Alarm kuralları** sayfasındaki kayıtlı ve yerleşik kural tabloları seçim, sütun filtreleri ve ayrı sayfalama sunar. Yerleşik katalogda 217 kural tanımı vardır. 178’inin pasif algılayıcısı bulunur. Bunların 79’u varsayılan olarak etkin, 99’u isteğe bağlıdır. Diğer 39 girdi katalogda belge amaçlı görünür.

**Yeniden analiz et** ile PCAP’i tekrar yüklemeden yeni kural eşleşmelerini arayın. Ekranda önce taranan paket sayısı, ardından alarmların birleştirilme durumu görünür. Aynı alarm bir kez kaydedilir ve önceki inceleme durumu korunur. İçe aktarmada atlanan paketler tarama kapsamına girmez. Oran kuralları en az 10 gözlemle değerlendirilir. Servis portu koşulu, gözlemlenen bağlantının ilgili porta gittiğini bildirir.

**Alarm kuralı ekle** ekranında yalnız gereken koşulları girin. Trafik yönü, kaynak ve hedef ağ türü, IP, IPv4/IPv6 CIDR, MAC, protokol, port, TCP bayrakları ve paket boyutu kullanılabilir. CIDR bloklarını ve portları virgülle, port aralığının sınırlarını kısa çizgiyle ayırın. **Tümü eşleşmeli** veya **En az biri eşleşmeli** koşulları aynı paket üzerinde değerlendirilir.

| Kural türü | Kullanım |
| --- | --- |
| **Paket koşulu** | Paketin alanlarını değerlendirir. Dış hedef portuna giden trafik ve internete yanıt veren yerel TCP portu için şablonlar vardır. |
| **Zaman penceresinde eşik** | Yakalama zamanını sabit aralıklara böler. Yakalama, kaynak IP, hedef IP veya akış bazında paket, bayt ya da farklı değer sayısını denetler. |
| **Algılanan protokol olayı** | SMB paylaşım listeleme, DNS bölge aktarımı ve uzun CNAME zinciri, SNI’siz TLS, standart dışı SSH tanıtımı, HTTP Basic ve açık metin FTP kimlik doğrulaması olaylarını kullanır. Eski yakalamalarda olayları çıkarmak için yeniden analiz çalıştırabilirsiniz. |

Formun yanında kural özeti ve örneği görünür. **Eşleşmeleri önizle** kayıt oluşturmadan eşleşen paket ve akış sayılarını verir. Yerel ağ sınıfı RFC 1918, IPv6 ULA ve bağlantı yereli adreslerini kapsar. Genel adres alanı kullanan kurumlar kendi CIDR koşullarını ekleyebilir. Manuel kurallar eşleşen akış başına bir alarm oluşturur. Etkin kural, açık yakalamaya kaydedildiğinde, diğerlerine özet veya alarm listesi ilk açıldığında uygulanır. **Düzenle** ile ad, öncelik ve koşulları değiştirebilirsiniz. Eşleşmeye devam eden alarmların inceleme ve görünürlük durumları korunur.

İsteğe bağlı iki proxy kuralı, aynı adres çifti için 300 saniyede en az üç farklı akışta gözlenen HTTP `CONNECT` isteklerini değerlendirir. Özel ağ ve genel IP hedefleri ayrı MITRE eşlemeleri kullanır. Yetkisiz DHCP sunucusu kuralı yetkili sunucu listesine ihtiyaç duyar. [T1090.001](https://attack.mitre.org/techniques/T1090/001/) · [T1090.002](https://attack.mitre.org/techniques/T1090/002/) · [T1557.003](https://attack.mitre.org/techniques/T1557/003/)

#### DNS güvenlik listeleri

**Kütüphaneleri güncelle**, AdGuard HostlistsRegistry listelerini yeniler ve yeni liste sürümüyle taranmamış yakalamaları sıraya alır. Otomatik güncelleme etkinken listeler 24 saatte bir kontrol edilir. İndirme kesilirse önceki kopya kullanılır ve 15 dakika sonra tekrar denenir. Yeni yakalamalar mevcut listelerle taranır.

Okunabilen UDP sorguları ve tek TCP paketinde tamamlanan DNS mesajları, tam alan adı, alt alan adı ve desteklenen istisna kurallarıyla eşleştirilir. Yakalama başına her kaynak cihaz ve alan adı için bir orta önem alarmı oluşturulur. Ayrıntıda paket, kaynak cihaz, sorgu sayısı ve liste sürümleri yer alır. Sonraki taramalarda önceki durum ve ilk kanıt korunur.

### Hassas veri bulguları

Bir eşleşmeyi doğrulamak için önce paket türünü ve eşleşmenin yük içindeki konumunu kontrol edin. Değerin maskesini kaldırdığınızda **İncelenmedi** durumundaki bulgu **Görüldü** olur. İçeriği doğruladıktan sonra inceleme sonucunu ayrıca kaydedin.

İçe aktarma sırasında etkin kurallar paket yüklerini tarar. **Hassas veri bulguları** sayfasında veri türüne, kategoriye, önem derecesine, cihaza, paket türüne ve inceleme durumuna göre filtre uygulayabilirsiniz. Ana sayfadaki özet, toplam bulgu sayısını, bulgu içeren paket sayısını ve yüksek veya kritik bulgu sayısını gösterir. Dağılım grafiğindeki bir çubuğu seçmek ilgili filtreyle bulgu listesini açar.

- Satıra tıklamak paket ayrıntısını açar. Maskeli değeri tıklamak ayrıca HEX penceresini açar ve bulgunun baytlarına kaydırır. İlgili baytlar maskeli ve vurgulu görünür.
- **Paket listesi** üzerinden bir paket seçip **HEX görünümü** veya **Paketin tamamını göster** düğmesine tıklayın. Birden fazla kayıtlı bulgu varsa kural ve bayt konumuna göre seçim yapın. HEX penceresini açmak veya başka bir bulgu seçmek durumunu değiştirmez.
- **Eşleşen değeri göster**, aynı pakette tespit edilen eşleşmenin tüm birebir tekrarlarını açar. Açılan değer kopyalanabilir ve bulgu **Görüldü** olarak işaretlenir. Bulguları tek tek veya toplu olarak **İncelendi** ve **Yanlış pozitif** yapabilirsiniz. **Filtreye uyan tüm bulguları seç** komutundan sonra istediğiniz satırları seçimden çıkarabilirsiniz.
- **Yakalama kuralları** sayfasında 64 yerleşik kuralı ve özel kuralları düzenleyebilir veya devre dışı bırakabilirsiniz. Bir kural için regex, ad, kategori ve önem seviyesi girin. `reference=(?<value>[A-Z]{3}-[0-9]{4})` deseninde `value` grubundaki referans maskelenir. Grup belirtilmezse eşleşmenin tamamı maskelenir. **Regex’i test et** ile kaydetmeden önce maskeli ve vurgulu önizlemeyi görebilirsiniz.
- İlk Docker kurulumunda 64 yerleşik kural `capture-rule-seed.json` dosyasından PostgreSQL’e eklenir. Tarama kayıtlı kuralları veritabanından okur. Düzenlenen, devre dışı bırakılan ve özel kurallar yükseltmede korunur. Yerleşik kart ve IBAN desenleri Luhn ve Mod 97 doğrulaması kullanır.
- **Yakalamayı tara** düğmesine basıp hangi kuralların çalışacağını seçin. Tüm etkin kuralları, yalnızca kendi kurallarınızı veya tek bir kuralı kullanabilirsiniz. Tarama kayıtlı paketleri okur. Tarama bir veya birden çok kategoriyle sınırlanabilir. Önceki bulgular varsa uygulama onay ister. Yeni tarama tamamlandığında önceki bulgular yenileriyle değiştirilir ve inceleme durumları sıfırlanır. Tarama çubuğu geçici olarak tablonun yerini alır. Tamamlanma bildirimi beş saniye görünür.

`GET /sessions/{sid}/sensitive-data` bulguları sayfalar ve eşleşen değerleri maskeli döndürür. `packet_id`, `category`, `severity`, `packet_type`, `data_type`, `review_status` ve `device_ids` desteklenir. `GET /sessions/{sid}/sensitive-data/scan/plan` tarama seçeneklerini verir. `POST /sessions/{sid}/sensitive-data/scan` taramayı başlatır. Aynı adrese `GET` isteği ilerlemeyi döndürür. `scan_status`, saklanan sonuç için `stored`, henüz taranmamış yakalamadaki tek paket için `packet`, taranmamış liste için `not_scanned` olur.

Python’da `wirequarry.sensitive_data_detector.detect_sensitive_data` bayt veya HEX metni alır ve kurulumu tamamlanmış çalışma alanının veritabanını kullanır. `SensitiveDataDetector.scan_many` birden fazla paketi işler ve isteğe bağlı `workers` parametresini kabul eder. 1 MiB’ı aşan yüklerin ilk ve son 100 KiB’ı taranır. Algılama tek pakette okunabilen içeriği kapsar.

### Protokol kuralları

| Mod | Yeni içe aktarma | Varsayılan görünüm | Gizli trafik gösterildiğinde |
| --- | --- | --- | --- |
| `full` | Kaydeder ve analiz eder | Görünür | Görünür |
| `record_only` | Kaydeder ve analiz eder | Gizli | Görünür ve dışa aktarılabilir |
| `ignore` | Paketi atlar | Gizli | Gizli |

WireGuard ve QUIC varsayılan olarak `record_only` modundadır. **Gizli trafiği göster** görünümü geçici olarak değiştirir. Gizli trafiğin dışa aktarımı ayrıca seçilir. Hazır bir yakalamada protokol kuralını değiştirmek görünürlüğü hemen günceller. Saklanan paketler korunur. Bu kuralları yeni dosyaya uygulamak için içe aktarma sırasında **Bu oturumun protokol kurallarını kullan** seçeneğini işaretleyin. Yeni içe aktarmada atlanan paketlerin ham baytlarına erişmek için kaynak PCAP gerekir.

### Yakalama incelemeleri

**Yakalamalar → Yakalama incelemeleri** sayfası karşılaştırmaları ve vakaları açar. Karşılaştırmada iki yakalamanın cihaz, protokol, alan adı, servis, DNS, TLS ve alarm farkları paket kanıtına bağlanır. Zaman aralığı her yakalamanın ilk görünür paketine göre saniye cinsindendir. Servis sayıları bu aralıkla örtüşen akışları kapsar. PDF, HTML ve JSON çıktıları aynı kapsamı kullanır. Bağlantılar yerel API’deki kanıt kaydını açar.

Akış veya HTTP kanıtında **İlgili paketleri göster** ile paket listesini açın. HTTP işleminin istek ve yanıt paketleri ayrılabildiğinde liste yalnız bu paketleri içerir. İşlem ayrı belirlenemediğinde pencere akış paketlerini gösterdiğini belirtir. HEX’i kapatınca paket ayrıntısına, paket ayrıntısını kapatınca kaldığınız kanıta dönersiniz.

**HTTP / TLS ayrıntısı** panelindeki **Hassas veri bulguları** düğmesi, ilgili paketlerin kayıtlı bulgularını açar. Maskeli değere tıklayınca paket ayrıntısı açılır ve HEX ilgili baytlara kayar. Eşleşen değer açıldığında bulgu **Görüldü** olur.

DNS ve TLS ayrıntıları protokol başına ilk 12.000 uygun paketi inceler. DNS gecikmesi eşleştirilen sorgu ve yanıtların ortalamasıdır. TLS envanteri okunabilen tam el sıkışmalarına dayanır. **Akış ayrıntısı → TCP teşhisi**, SYN ve SYN-ACK aralıklarını, bağlantı sıfırlamalarını ve aynı sıra numarası ve içeriğe sahip segmentleri gösterir. Bu segmentleri paket kaybı incelemesinde diğer kanıtlarla birlikte değerlendirin.

Bir **vaka** 2–12 yakalamayı bir araya getirir. Karşılaştırmaya başlamadan önce yakalama noktalarını, cihaz saatleri arasındaki farkı ve NAT nedeniyle değişen uçları kontrol edin. Gözlem noktası, saat düzeltmesi ve `IP, port, ortak IP, ortak port` biçimindeki NAT eşlemesi yakalama bazında kaydedilir. Grafik ortak cihaz adreslerini, alan adlarını, görülebilen sertifika parmak izlerini ve JA3 gözlemlerini kanıta bağlar. TCP başlangıçları yön, eşlenen uçlar ve sıra numarasıyla karşılaştırılır. Yakalama başına en fazla 4.000 SYN incelenir.

**Maskeli kopyayı indir**, görünür TCP ve UDP başlıklarından PCAPNG üretir. IP ve MAC adresleri her kopyada ayrı, kopya içinde tutarlı biçimde eşlenir. Uygulama yükü, yorumlar, arayüz adları, TCP seçenekleri ve özgün sıra numaraları çıkarılır. Zamanlar göreli hale getirilir.

#### Vaka rolleri ve entegrasyon

Vaka sahibi kendi yakalamalarını ekleyebilir. Yönetici tüm vakaları görebilir. Görüntüleyici ve düzenleyici anahtarları var olan oturum yetkisini ilgili vakayla sınırlar. Düzenleyici vaka adını ve gözlem noktalarını değiştirebilir. Yakalamaları ve erişim anahtarlarını vaka sahibi veya yönetici yönetir. Denetim kaydı oluşturma, düzenleme, yetki verme ve iptal işlemlerini gösterir. Anahtar bir kez gösterilir ve özeti saklanır.

Oturum açtıktan sonra API kılavuzuna `/api-reference`, OpenAPI şemasına `/openapi.json` adresinden erişin. Kılavuzda İngilizce için `lang=en`, yöntem, yol veya açıklamayla arama için `q` kullanabilirsiniz. Yerel MCP istemcisi, WireQuarry hesabı ve erişilebilir bir vakanın anahtarıyla vaka özetini ve yakalama karşılaştırmasını salt okunur sunar. İstemci 2025-11-25 stdio el sıkışmasını kullanır. Yerel HTTP kurulumu ve Python test ortamıyla çalıştırabilirsiniz.

Örnek yanıtlar temel alanları gösterir. Kimlikleri, seçim belirteçlerini ve dosya özetlerini kendi isteğinizin sonuçlarından alın. İçe aktarma sırasında HTTP, SSE ve WebSocket aynı ilerleme oranını döndürür. Örneğin `progress: 0.25` aktarımın %25 tamamlandığı anlamına gelir.

```sh
PYTHONPATH=backend WIREQUARRY_ACCOUNT_USERNAME='<hesap-adı>' WIREQUARRY_ACCOUNT_PASSWORD='<parola>' \
  WIREQUARRY_CASE_TOKEN='<görüntüleyici-anahtarı>' \
  .venv/bin/python -m wirequarry.investigation_mcp --case 1 --port 8765
```

Yerel Ollama için `WIREQUARRY_OLLAMA_MODEL` değişkenine kurulu model adını yazın. Yönetici bulgu sıralaması istediğinde değişim türleri ve ölçümler `127.0.0.1:11434` adresindeki modele gider. Sonuçlar mevcut kanıt kayıtlarına bağlanır.

**Analiz çalışma alanı**nda protokol olaylarını listeleyin. Kanıt bağlantısı varsa ilgili paketi veya akışı aynı ekranda açın. TLS parmak izi geçmişi, Scapy ayrıştırıcı karşılaştırması, akış ölçümleri ve birincil veritabanı ile DuckDB sorgu karşılaştırması ayrı sekmelerdedir.

### Modüller

| Modül | Görevi |
| --- | --- |
| `import_service`, `capture` | PCAP/PCAPNG dosyasını en çok 10.000 paketlik işlemlerle okur. İlerleme WebSocket ve SSE ile alınabilir. Okunamayan kayıtlar mümkün olduğunda atlanır, iptal edilen içe aktarmanın kısmi verileri temizlenir. |
| `device_identifier` | Yerel OUI, ARP, DHCP, mDNS, NetBIOS ve uygun TLS SNI gözlemleriyle cihaz bilgisi çıkarır. Türler gözlemlerden tahmin edilir. |
| `traffic_risk_engine` | Paket metaverisini ve ayrıştırılmış olayları değerlendirir. `protocol_events`, manuel kuralların kullanabildiği olayları paket referansıyla saklar. |
| `protocol_tracker` | Saklama ve görünürlük kurallarını uygular. `filtered_packets`, varsayılan paket görünümünü yansıtır. |
| `relationship_graph` | Cihaz bağlantılarını hesaplar. Grafik yerleşimi tarayıcıda arka planda oluşturulur. |
| `http_inspector` | HTTP/1.x isteklerini yanıtlarla eşler ve gövde önizlemesi oluşturur. TLS ClientHello içindeki açık SNI okunabilir. Eksik TCP parçalarında eşleştirme kısmi kalabilir. |
| `plugins/` | Yerel Python analiz eklentilerini keşfeder. Eklenti, parametresiz oluşturulabilen bir `analyzer.BaseAnalyzer` alt sınıfı sağlar. İçe aktarıcı paket başına `on_packet(pkt)`, birleşen akış başına `on_flow_end(flow)` ve sonda `finalize()` çağırır. Eklentiler uygulama sürecinde çalışır. |

Depolama işletim sisteminin dosya korumasını kullanır.

### Testler

Docker derlemeyi kendi içinde yapar. Testleri yerelde çalıştırmak için proje dizininde Python 3.12 ve Node.js 22 veya üzerini kullanın.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-dev.txt
(cd backend && ../.venv/bin/python -m pytest)
npm ci --prefix frontend
npm run build --prefix frontend
(cd frontend && npx playwright install chromium && npm test -- --trace off)
```

## English

Start a network investigation by identifying where and when the traffic was captured. In WireQuarry, use an alert, device, or domain to find the relevant flow, then check the packet number and captured bytes.

[Getting started](#start-with-docker) · [Accounts](#accounts-and-capture-access) · [Captures](#manage-captures) · [Traffic and devices](#column-filters) · [HTTP / HTTPS](#language-and-http-inspection) · [Alerts](#packet-bytes-and-alerts) · [Sensitive data](#sensitive-data-findings) · [Cases](#capture-investigations) · [Tests](#testing)

### Start with Docker

For a new Docker deployment, start the services with `./docker/install.sh up`. Run `./docker/install.sh code` to issue a one-time code and open [WireQuarry](http://127.0.0.1:8765/) to create the administrator account. To change the port, run `WIREQUARRY_PORT=8767 ./docker/install.sh up`. [Setup and LAN access](architecture.md#first-docker-setup)

Choose your language from the flag menu at first sign-in. Start the tour from the welcome dialog. Choose **Don’t show again** to save that preference to your account. The compass button in the top bar opens the current page’s tour at any time. Find the **Network review** and **Analysis workbench** pages under **Analysis** in the side menu.

To stop the services, run `./docker/install.sh stop`.

### Storage and deployment

PostgreSQL stores accounts, capture metadata, packet and flow indexes, rules, review states, and cases. The application volume keeps the raw `.frames` files used for hex and exports, the library cache, and the MAC/name archive. The `mac-addresses.sqlite3` archive keeps device identities independently of capture history. Each container uses its own persistent volume. [Architecture and deployment](architecture.md#english)

### Accounts and capture access

The administrator can see all real captures. Users can inspect and export their own captures, packet bytes, flows, alerts, and findings. Device names, type assignments, and saved filters are tied to accounts. On the first upgrade, older captures without an owner are assigned to the administrator. The administrator manages alert rules, capture rules, the device type catalog, and library updates. Users can apply enabled rules to their own captures.

**Admin panel → Users** shows the last successful sign-in, active sessions, completed real captures, and packet counts. Open a capture’s packet list from the user details. Sample captures are excluded from user statistics. Use the status filter to find accounts whose access was removed. A new account using the same username receives a new ID. [Invitations, passwords, two-step verification, and SMTP](account-security.md#english)

Reset the administrator password from the Docker host using the commands for your deployment. [Recover the administrator password](account-security.md#recover-the-administrator-password)

#### Filter users

**Find a user** searches usernames, full names, email addresses, and organizations. Narrow the results using the filters under the column headings.

| Column | Filter and example |
| --- | --- |
| Username, Full name, Email | Enter part of a value. For example, search for `@example.org` in Email. |
| Role, Account status | Select one or more options. Combine the **User** role with **Suspended** status to find suspended users. |
| Last successful sign-in | Choose a date range in the browser’s local time or select **Never signed in**. |
| Captures, Uploaded packets, Active sessions | Set either bound or both. To find accounts with an open session, enter `1` under **Active sessions → At least**. |

Both endpoints are inclusive. Enter the same value twice for an exact match. A row must match any selected option within a column and all conditions across columns. Changing a filter returns to the first page. Filters persist when you return from a profile. Use × beside a filter to remove it or **Clear all filters** to start over.

#### Sign up and choose a password

If **Sign up** appears on the sign-in page, public registration is open. If the form asks for a password, choose one and select **Create account**. If it offers **Send verification link**, open the link in your email within 30 minutes. Enter a password that meets the displayed requirements twice, select **Save password**, and sign in.

Administrators can change length limits and required character types under **Admin panel → Security → Password policy → Edit**. The current rules apply when saving a password, even through a link sent before the change. Existing passwords remain valid. [Registration and email settings](account-security.md#public-registration-and-email-verification)

#### Sign in through the API

1. Check `captcha_mode` in `GET /auth/registration`. The values `login` and `both` require CAPTCHA at sign-in. For the built-in CAPTCHA, start with `GET /auth/captcha?action=login` and send the client’s result in `captcha_token`.
2. Send `username`, `password`, and, when required, `captcha_token` in the JSON body of `POST /auth/login`. Include `X-WireQuarry-Request: 1` on sign-in and state-changing requests. If you send `Origin`, match the application’s scheme, host, and port.
3. For two-step verification, supply the authenticator code or an unused recovery code in `code`. If a `403` response asks for the second factor, repeat the login request with the code. When CAPTCHA is enabled, each attempt requires a fresh verification.
4. Keep the session cookie for subsequent requests. On `429`, wait for the interval in `Retry-After` before retrying.

### Manage captures

1. Import a PCAP or PCAPNG file from the top bar. The per-file limit is 5 GiB. If your account has no real capture, WireQuarry prepares a synthetic sample on first use. A previously created sample stays available after you import a file.
2. Open **Captures** to see the filename, import time, and source IP observed by the server. Older records may show an unknown IP. On Docker Desktop, the address may belong to the network bridge.
3. Hiding a capture removes it from the top selector. Restore it from **Captures**. **Hide packet** removes a packet from working lists and exports. Restore it in **Captures → Hidden packets**. Raw packets and analysis records remain stored.

**Export** follows the active table. In Flows it includes packets from flows matching the risk and finding filters. In Devices it includes packets sent or received by matching devices. The alert list exports evidence packets, while alert details export filtered packets from the related flow. Check the packet count in the preview before downloading.

Select **Has findings** in a packet or flow row to inspect its findings. In a flow, select a masked value to open the packet at the matching hex offset. Close the dialogs to return to the same list.

On HTTP / HTTPS, **Export** defaults to filtered CSV or JSON records. **Packets linked to matching records** replays each connection to identify the relevant frames. The preview reports records without verified frames. **Entire capture** clears the list filters. Hidden traffic requires a separate selection.

In **Saved filters**, name your filter and select **This capture only** to restrict it to the current file. Device filters match by MAC address. Use the pencil icon to rename a filter or replace its conditions.

WireQuarry exports JSON, CSV, PCAP, PCAPNG, and PDF. Choose PCAPNG when exporting a capture that contains more than one link type as a packet file. Packet table filters also apply to packet exports.

### Column filters

Open a filter just below its column heading. The filters move with the table when you scroll horizontally. Apply filters to several columns to keep only rows that meet every condition. General search covers all columns. For example, search for `15:30:00` in the time column. Traffic tables offer 50, 100, 200, 500, or 1,000 rows per page.

**Packet list**, **Flows**, **HTTP / HTTPS**, **Alerts**, **Protocol details**, and **Sensitive data findings** support selecting multiple devices. The shared traffic pages keep the selection as you switch between them. In **Filter devices**, search by name, IP, or MAC, browse the results, and select up to 40 devices individually. **Select all devices** covers every identified device. You can then deselect individual devices. Results include records with any selected device as a source or destination. HTTP/TLS uses flow endpoints, and alerts use the evidence packet’s endpoints. **All protocols** clears the protocol filter.

**Source device** and **Destination device** show the custom name, observed hostname, or an IP or MAC address, in that order. Click a name to open the device details. **Show device packets** lists sent and received packets in this panel, respecting the protocol selected on the Devices page. **Show device flows** opens Flows with the device selected.

Select a packet number to inspect it in the side panel. From an evidence dialog, the packet opens in a nested dialog. Closing hex and then the packet preserves the original table, filters and page. **Show flow packets** covers the connection. In HTTP / HTTPS, **Show related packets** shows the selected transaction and indicates if the full flow is used instead. Choose **Open in packet list** or **Open flow in packet list** to switch to the full table.

After scanning a capture, use **Has findings** or **No findings** in **Packet list** and **Flows**. These filters and the flow findings dialog exclude false positives. You can still review them in **Sensitive data findings**.

### IoT review

Open **Devices → IoT review** to inspect visible packets from an existing capture without importing it again. Select a name or MAC address to focus the timeline on one device. The MAC filter carries over to packets, flows and findings. Select the MAC chip to clear it.

- **Coverage** shows distinct unicast source MACs and truncated frames. A capture on a switched network may miss other clients’ internet connections. Multiple sources do not guarantee complete visibility.
- **Delivery** uses the Ethernet destination, even when the ARP target hardware address is empty. Frames without an Ethernet header are classified as unknown. Flow counts and byte totals cover matching packets.
- **Devices** combines DHCP, mDNS, vendor and local announcement evidence. Manual names and types take precedence. Recognized formats include Tuya 55AA and 6699, TP-Link UDP 20002 responses, Xiaomi miIO and SSDP. A protocol label does not establish model or firmware version.
- **OTA timeline** shows DHCP messages, discovery, format changes and potential HTTP update requests. Gaps of at least 30 seconds between matching announcements link to the previous packet. The interval does not measure downtime. Select a packet number for hex or **Files** on a matched HTTP response to inspect the file and SHA-256 digest. HTTPS payloads remain encrypted. A download alone does not prove installation.
- **Finding validation** checks existing findings against field names, value format and protocol. Review identifiers, digests and potentially encrypted fields separately. Opening this view leaves masking and review states intact.

### Relationship graph playback

Use **Time range** to set the start and end. The clocks above the graph show both timestamps in your browser’s local time, down to milliseconds. The bar shows where this interval falls within the capture.

**Play timeline** advances in steps of one twentieth of the capture duration. If the selected interval ends before the capture does, playback starts at that endpoint. Choose **Pause timeline** to inspect the current links. Opening the time filter also pauses playback. Clear the filter to see the full capture.

### TCP streams and protocol fields

#### Follow a stream and read its graphs

1. Select a TCP flow in **Flows**. In **Follow TCP stream**, choose a direction and switch between **Text** and **HEX**. The preview flags sequence gaps and conflicting segments, masks known sensitive bytes, and links to the source packets.
2. In **TCP stream graphs**, select a metric. **Relative sequence number** tracks the stream’s progress over time. **Throughput** counts new payload bytes per second over the displayed measurement interval. **Retransmitted bytes** counts bytes in sequence ranges seen earlier. **Round-trip time** uses TCP ACK samples that can be matched reliably in the capture.
3. Select a point on the plot or choose an entry in **Source packet**, then open its packet number. Sequence and throughput use the timestamps recorded in the capture.

![TCP stream graphs showing relative sequence numbers in both directions and the selected source packet](screenshots/tcp-stream-graphs-en.png)

*Each direction has its own marker. The packet for the selected point appears below the plot.*

Flow inspection reads up to 12,000 packets or 24 MiB of captured data. The text and hex previews show up to 64 KiB per direction.

#### Filter and decode protocol fields

In **Packet list** or **Protocol details**, try `SYN + ACK` for **TCP flags**, `POST` and `204` for **HTTP method** and **HTTP status code**, and either `AAAA` or `28` for **DNS question type**. HTTP method and status match the same transaction. The packet table shows packets at its header timestamps. DNS question types come from question records complete within one packet. Protocol-field filters combine with other active filters and also apply when exporting packets.

To inspect traffic on a nonstandard port, open **Flows → Flow details → Decode as**. For example, choose **HTTP**, select **Port in this capture**, and enter `9001`. Choose **Decode** to see the HTTP method, response code, and source packets. Port scope examines up to 20 flows with the same transport. HTTP and TLS use TCP. DNS supports TCP and UDP. TLS previews are limited to ClientHello. The decoded fields appear in a preview.

### FTP and TFTP files

Open **Flows → Flow details → Transferred files** for an FTP control flow or TFTP request flow. FTP supports binary `TYPE I` `RETR` and `STOR` transfers. TFTP supports `RRQ` and `WRQ` in `octet` mode.

1. Check the file’s **Direction**, **Status**, **Size**, and **SHA-256**.
2. Open a control or data packet from **Source packets** to inspect transfer evidence.
3. Use **Download file** to save a verified transfer. WireQuarry checks the SHA-256 again when serving the download.

![Completed binary FTP transfer showing its SHA-256, source packets, and file download button](screenshots/ftp-file-extraction-en.png)

FTP and TFTP files are capped at 16 MiB each. Downloads require a complete, consistent transfer in the visible packets. Encrypted or resumed FTP and TFTP block-number rollover are outside the supported scope.

### Language and HTTP inspection

Use the flag menu to switch between Turkish and English. The browser remembers the choice, which also sets the PDF report language. Built-in alert names and descriptions are localized. Custom rule names appear as entered.

In the **HTTP / HTTPS** table, select **HTTP** to inspect plaintext transactions and open a row. The panel shows the recorded request and response start lines, headers, body size, and a text preview of the first 512 bytes. Authorization, Proxy-Authorization, Cookie, and Set-Cookie values are masked. TLS details use observable handshake information and SNI. Older imports show the fields stored by the release that imported them.

| Filter | What it does |
| --- | --- |
| **Filter servers** | Lists HTTP Host/URL values and TLS server names in the current capture. If a record has no name and the server endpoint can be inferred from the flow, it uses the server’s IP. |
| **Sensitive data** | **Has findings** checks only the packets of the individual HTTP request and response or TLS record. **No findings** requires visible packets with no match. Clear the filter to include transactions with no verified visible packets. Other transactions on the same domain and false positives are excluded. |
| **Filter methods** | Lists methods observed in the capture, such as `GET` and `POST`. Select `TLS` to include TLS records. |
| **Request match** | Shows plaintext HTTP requests that match a URL rule. |
| **Domain match** | Matches the HTTP server name or visible TLS SNI. |

Server and method filters allow multiple values. You can start with every value selected and remove individual entries. The filters apply together. Transaction details show the label source and matching rule. Matching uses rule syntax that can be evaluated from passive capture evidence.

Choose **Detail** to open a domain’s packets and HTTP/HTTPS records in separate tabs. **Filter devices** and **Filter servers** apply to both tabs. Server options here are IP addresses identified from flows. DNS queries fall outside an active server filter. **View relationship graph** opens the domain’s relationships with the selected devices. DNS edges start at the device sending the query. Reopening the domain restores its filters and active tab. Returning to the HTTP/HTTPS list preserves the list filters and page position.

**Packet appearances** counts packets that contain the domain in an HTTP header, TLS SNI, or DNS query. Each packet counts once. A header split across packets is associated with the packet where parsing completes. The details break the total down by protocol.

### Recover files from HTTP traffic

Select a plaintext transaction in **HTTP / HTTPS** and choose **Files**. The same dialog is available from the HTTP record in domain details.

1. Check the filename, server-reported media type, size, and SHA-256 hash.
2. Open a source packet to inspect its headers and Hex view. The dialog shows the total source packet count and links to the first 32 packets.
3. Choose **Download file** to save the body as an attachment. The server checks the SHA-256 again before sending the file. The existing capture is reused.

| Condition | Download behavior |
| --- | --- |
| Complete HTTP/1.0 or HTTP/1.1 response | Supports fixed length, chunked framing, and a connection close verified by TCP FIN. |
| Encoded content | The file retains its `Content-Encoding` and takes an `.encoded` suffix. Chunk framing bytes are excluded. |
| Missing, inconsistent, or hidden packets, or a response without its request | The dialog explains why the file is unavailable. |
| Bodyless response, encrypted TLS, or HTTP `206` range | Download is unavailable. |
| Oversized file or flow | Limited to 32 MiB per file and 100,000 packets or 128 MiB of captured bytes per flow scan. |

#### Files uploaded over HTTP

1. Select a plaintext HTTP/1.0 or HTTP/1.1 `multipart/form-data` request in **HTTP / HTTPS**. Open **Files → Uploaded files**.
2. Choose a file part and check its name, size, SHA-256, and source packets. Files with the same name remain separate by their position in the form. The list contains file parts.
3. Choose **Download file** to save the selected attachment. A complete request can be processed without a captured server response. Chunked requests are supported.

![HTTP Uploaded files tab showing a selected multipart attachment, its size, SHA-256, and source packets](screenshots/http-multipart-extraction-en.png)

Each form is limited to 64 MiB, 256 parts, and 64 files. Each file is limited to 32 MiB. Downloads require a complete request and closing boundary. Nested multipart and content-encoded request bodies are outside the supported scope.

Files download as attachments. The raw response body may contain sensitive or malicious content. Only signed-in accounts with access to the capture can download it.


#### Advertising, tracking, and domain categories

The **Web traffic categories** card on the home page counts labeled records. A record can have several categories. Click a category to open the HTTP/HTTPS list with that label applied.

| Source | Use |
| --- | --- |
| [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry#services-metadata) | Web service categories such as shopping, streaming, messaging, and games, plus DNS security lists. |
| [UT1 · Université Toulouse Capitole](https://dsi.ut-capitole.fr/blacklists/) | Shopping, news, streaming, social networks, banking, chat, games, educational games, webmail and VPN. [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). |
| [AdGuard Base and Tracking Protection](https://adguard.com/kb/general/ad-filtering/adguard-filters/) | Request and domain matching for advertising and tracking. |
| [v2fly Domain List Community](https://github.com/v2fly/domain-list-community) | Supported services and categories from the MIT-licensed list. WireQuarry verifies the release SHA-256 checksum. |
| [Curlie](https://curlie.org/docs/en/rdf.html) | Maps homepage listings from selected Turkish and English branches. Conflicting categories are skipped. The archive is about 170 MiB. [CC BY 3.0](https://curlie.org/docs/en/license.html). |
| [TRABİS](https://www.trabis.gov.tr/content/gerekliBelgeler) | An offline rule labels domains under `gov.tr` as Government. |

For installation-specific evidence, place an optional `reviewed-domains.json` in the data directory. Use a JSON array of records such as `["example.org", "education", "Source name", "https://example.org/"]`. The server reads it at startup. Use public references only, as users can see the sources.

UT1, Curlie and V2Fly downloads are off by default and can be enabled separately. Existing UT1 cache entries remain available until a successful refresh. WireQuarry automatically reclassifies existing captures when the lists change. You don't need to upload the PCAP again.

The progress bar shows administrators how many captures have finished and how many HTTP/HTTPS records have been processed, including records with no matches. Standard users see progress only for the selected capture. The bar reaches 100% once all results have been saved. If a capture fails, its previous labels remain available and the library card shows an error. An open HTTP/HTTPS table refreshes automatically once results for that capture are saved.

Under **Admin panel → Libraries**, see each **Source URL** and the last check time. Control **Download from external sources** separately for DNS security, HTTP/HTTPS ads and trackers, and domain categories. **Update** on a card queues only that library. The card shows queue status, download progress, and the result. You can request updates from other cards in the meantime. **Update libraries** at the top refreshes all enabled lists. Local matching continues with cached copies. If you disable a library during a download, the settings request finishes after that download completes.

### Packet bytes and alerts

Use severity to decide which alerts to review first. Read the rule name, flow, and evidence packet together. When handing off a finding, record the capture name, packet number, and timestamp. Add the hex offset when the bytes are part of the evidence.

#### Packet details and hex

Packet details show the source and destination devices and IP addresses. **Hex view** under **Show flow packets** opens the stored bytes in a dialog. The preview shows the first 1 KiB. Select **Show full packet** to access the remaining bytes. For packets larger than 64 KiB, use the chunk controls in the same dialog. When the packet has sensitive data findings, one button opens their list.

#### Review alerts

**DHCP details** shows the source device, MAC address, message type and original source IP. The requested IP comes from DHCP option 50. The previous hostname link opens the last visible Discover or Request carrying a name for that client MAC in this capture. A dash indicates missing data.

Each alert has a unique 16-digit number. Open the capture and paste the number into search or the **Alert number** filter. The number stays the same when the status changes. Include hidden records in the status filter when looking for hidden alerts. Multiple alerts can share the same rule code.

Alerts are sorted by critical, high, medium, and low severity, then newest first within each severity. Clicking a row selects it. **Detail** opens the flow’s packets with column filters, search, and pagination. When both devices are known, their connection is shown as well. **Back to alerts** preserves the list filters.

- Opening a new alert marks it **Viewed**. You can move **New** and **Viewed** alerts into review, then mark them **False positive** or **Closed**. Closed alerts can be hidden and restored while keeping their closed status.
- Row checkboxes and the header checkbox apply to the current page. **Select all matching alerts** includes other pages. The selection persists while the filters remain the same. The server rechecks matching records and valid transitions before a bulk action.
- Alert details show **Description**, **Impact**, and **Resolution** from the rule. Use **Alert rules → Edit** to save the text separately in Turkish and English. All three fields are optional for custom rules. Empty fields display **Not added** in the active language. Older shared custom rule text is preserved in both languages. Edits also appear on existing alerts.

#### Alert rules and reanalysis

**Alerts → Alert rules** provides separate tables for saved and built-in rules, with column filters and pagination. The built-in catalog contains 217 definitions. Of the 178 with passive detectors, 79 are enabled by default and 99 are optional. The remaining 39 are catalog entries for reference.

Use **Reanalyse** to look for new rule matches in the stored packets. You’ll see a packet counter first, then the status of the alert merge. WireQuarry keeps the review status of existing alerts and stores each alert only once. Packets excluded at import are outside the scan. Ratio rules require at least 10 observations. A service-port condition indicates a connection to that port.

In **Add alert rule**, enter the conditions your rule needs. Available fields include traffic direction, source and destination network type, IP, IPv4/IPv6 CIDR, MAC, protocol, port, TCP flags, and packet size. Separate CIDR blocks and ports with commas, and port range bounds with a hyphen. **Match all conditions** and **Match any condition** are evaluated on a single packet.

| Rule type | Use |
| --- | --- |
| **Packet condition** | Checks packet fields. Templates cover traffic to an external destination port and a local TCP port responding to the internet. |
| **Time-window threshold** | Splits capture time into fixed windows. Checks packet, byte, or distinct value counts per capture, source IP, destination IP, or flow. |
| **Detected protocol event** | Uses events for SMB share enumeration, DNS zone transfers and long CNAME chains, TLS without SNI, unusual SSH identification, HTTP Basic, and cleartext FTP authentication. Run reanalysis on older captures to extract events. |

The editor shows a summary and example beside the form. **Preview matches** counts matching packets and flows without saving a rule. The local network class covers RFC 1918, IPv6 ULA, and link-local addresses. Add custom CIDR conditions for organizations that use public address space internally. A custom rule generates one alert per matching flow. An enabled rule applies to the open capture on save and to other captures when their summary or alert list first opens. Use **Edit** to change the name, priority, and conditions. Review and visibility states survive for alerts that still match.

Two optional proxy rules look for HTTP `CONNECT` requests between the same address pair in at least three flows within 300 seconds. Private network and public IP destinations have separate MITRE mappings. The unauthorized DHCP server rule requires an allowlist of approved servers. [T1090.001](https://attack.mitre.org/techniques/T1090/001/) · [T1090.002](https://attack.mitre.org/techniques/T1090/002/) · [T1557.003](https://attack.mitre.org/techniques/T1557/003/)

#### DNS security lists

**Update libraries** refreshes AdGuard HostlistsRegistry lists and queues captures that have yet to be scanned with the new revision. When automatic updates are enabled, WireQuarry checks every 24 hours. A failed download leaves the previous copy active and is retried after 15 minutes. New captures are scanned with the available lists.

Readable UDP queries and DNS messages complete in one TCP packet are matched using exact names, subdomains, and supported exceptions. WireQuarry raises one medium-severity alert per device and domain in a capture. Alert details show the packet, device, query count, and list revisions. Later scans preserve the previous state and first evidence.

### Sensitive data findings

Before validating a match, check the packet type and the location of the match in the payload. Revealing the value marks an unreviewed finding as **Viewed**. Record your review decision separately after checking the evidence.

Enabled rules scan packet payloads during import. In **Sensitive data findings**, you can filter by data type, category, severity, device, packet type, and review status. The dashboard shows total findings, packets with findings, and high or critical findings. Select a bar in the distribution chart to open the findings with that filter applied.

- Click a row to open packet details. Click the masked value to open hex and scroll to the match. The matching bytes are masked and highlighted.
- In **Packet list**, select a packet and click **Hex view** or **Show full packet**. If the packet has multiple stored findings, select one by rule and byte offset. Opening the window or switching findings leaves the review status unchanged.
- **Reveal matched value** opens all exact detected occurrences of the value in the packet. You can copy the revealed value, and the finding is marked **Viewed**. Mark findings **Reviewed** or **False positive** individually or in bulk. After choosing **Select all matching findings**, you can deselect individual rows.
- In **Capture rules**, you can edit or disable the 64 built-in rules and any custom rules. Enter a regex, name, category, and severity. In `reference=(?<value>[A-Z]{3}-[0-9]{4})`, the `value` group masks just the reference. Without a group, the entire match is masked. Use **Test regex** for a masked and highlighted preview before saving.
- The first Docker startup adds all 64 built-in rules to PostgreSQL from `capture-rule-seed.json`. Scans read the saved rules from the database. Upgrades preserve edits, disabled rules, and custom rules. Built-in card and IBAN patterns use Luhn and Mod 97 validation.
- Select **Scan capture** and choose which rules to run on the stored packets. You can use all enabled rules, just your custom rules, or one specific rule. You can limit the scan to one or more categories. If previous findings exist, the app asks for confirmation. A completed scan replaces the previous findings and resets their review states. The progress bar temporarily replaces the table. The completion message appears for five seconds.

`GET /sessions/{sid}/sensitive-data` paginates findings and returns masked match values. It supports `packet_id`, `category`, `severity`, `packet_type`, `data_type`, `review_status`, and `device_ids`. `GET /sessions/{sid}/sensitive-data/scan/plan` returns the scan options. `POST /sessions/{sid}/sensitive-data/scan` starts a scan, and `GET` on the same route returns progress. The `scan_status` is `stored` for saved results, `packet` for a single packet in an unscanned capture, and `not_scanned` for an unscanned list.

In Python, `wirequarry.sensitive_data_detector.detect_sensitive_data` accepts bytes or hex text and uses the initialized workspace database. `SensitiveDataDetector.scan_many` processes multiple packets and accepts an optional `workers` argument. For payloads larger than 1 MiB, the scanner reads the first and last 100 KiB. Detection covers readable content within an individual packet.

### Protocol rules

| Mode | New import | Default view | With hidden traffic shown |
| --- | --- | --- | --- |
| `full` | Stores and analyzes packets | Visible | Visible |
| `record_only` | Stores and analyzes packets | Hidden | Visible and exportable |
| `ignore` | Skips packets | Hidden | Hidden |

WireGuard and QUIC use `record_only` by default. **Show hidden traffic** temporarily changes the view. Select hidden traffic separately when exporting. Changing a protocol rule in a ready capture updates visibility immediately. Stored packets remain available. To apply these rules to a new file, select **Use protocol rules from this session** during import. You need the source PCAP to recover raw bytes for packets skipped during import.

### Capture investigations

Open **Captures → Capture investigations** for comparisons and cases. Comparisons connect differences in devices, protocols, domains, services, DNS, TLS, and alerts to packet evidence. Time ranges are in seconds relative to each capture’s first visible packet. Service counts cover flows overlapping that interval. PDF, HTML, and JSON exports use the same scope. Report links open the evidence record in the local API.

Use **Show related packets** within flow or HTTP evidence. Where the request and response packets can be identified separately, the list shows the packets for that transaction. The window identifies cases where it shows packets from the enclosing flow. Closing hex restores the packet details, and closing the packet returns to the evidence you were reviewing.

**Sensitive data findings** in **HTTP / TLS details** opens the saved findings from the related packets. Click the masked value to open the packet and jump to the matching bytes in Hex. Revealing a matching value marks the finding as **Viewed**.

DNS and TLS details examine the first 12,000 eligible packets per protocol. DNS latency is the average of matched queries and replies. TLS inventory uses observable complete handshakes. **Flow detail → TCP diagnostics** shows SYN and SYN-ACK timing, resets, and segments with the same sequence number and payload. Evaluate those segments alongside other evidence when investigating packet loss.

A **case** combines 2–12 captures. Before comparing them, check the capture points, clock differences, and any endpoints rewritten by NAT. Observation points, clock adjustments, and NAT mappings in `IP, port, shared IP, shared port` format are stored per capture. The graph connects shared device addresses, domains, visible certificate fingerprints, and JA3 observations to evidence. TCP starts are compared using direction, mapped endpoints, and sequence number. Up to 4,000 SYN packets are sampled per capture.

**Download masked copy** produces a PCAPNG of visible TCP and UDP headers. IP and MAC addresses are remapped consistently within each copy with a fresh mapping per export. Payloads, comments, interface names, TCP options, and original sequence numbers are removed. Timestamps become relative.

#### Case roles and integrations

Case owners can add their own captures. The administrator can access all cases. Viewer and editor keys narrow the permissions of an existing session to the relevant case. An editor can change the case name and observation points. The case owner or administrator manages captures and access keys. The audit log records creation, edits, grants, and revocation. A key is shown once and kept as a hash.

After signing in, open `/api-reference?lang=en` for the English API reference or `/openapi.json` for the schema. Use `q` to search by method, path, or description. The local MCP client provides read-only access to a case summary and capture comparison using a WireQuarry account and a key for a case that account can access. It uses the 2025-11-25 stdio handshake. Run it with the local HTTP setup and Python test environment.

Example responses show selected fields. Use the IDs, selection tokens and file hashes returned by your own requests. HTTP, SSE and WebSocket report the same import progress ratio. For example, `progress: 0.25` means the import is 25% complete.

```sh
PYTHONPATH=backend WIREQUARRY_ACCOUNT_USERNAME='<username>' WIREQUARRY_ACCOUNT_PASSWORD='<password>' \
  WIREQUARRY_CASE_TOKEN='<viewer-key>' \
  .venv/bin/python -m wirequarry.investigation_mcp --case 1 --port 8765
```

For local Ollama, set `WIREQUARRY_OLLAMA_MODEL` to an installed model name. When the administrator requests findings to be ranked, the change types and metrics go to the model at `127.0.0.1:11434`. Results link to existing evidence records.

In **Analysis workbench**, follow the packet or flow link next to a protocol event when evidence is available. Use the other tabs for TLS fingerprint history, comparison with the Scapy parser, flow metrics, or a query comparison between the primary database and DuckDB.

### Modules

| Module | Purpose |
| --- | --- |
| `import_service`, `capture` | Read PCAP and PCAPNG in transactions of up to 10,000 packets. Progress is available over WebSocket and SSE. Unreadable records are skipped when possible. Canceled imports have their partial data removed. |
| `device_identifier` | Uses local OUI data and observations from ARP, DHCP, mDNS, NetBIOS, and applicable TLS SNI. Device types are inferred from observations. |
| `traffic_risk_engine` | Evaluates packet metadata and parsed events. `protocol_events` stores events with packet references for custom event rules. |
| `protocol_tracker` | Applies storage and visibility rules. `filtered_packets` reflects the default packet view. |
| `relationship_graph` | Builds device connections. The browser lays out the graph in the background. |
| `http_inspector` | Pairs HTTP/1.x requests and responses and creates body previews. It can read visible SNI from TLS ClientHello. Incomplete TCP segments can leave partial matches. |
| `plugins/` | Discovers local Python analyzers. An extension supplies an `analyzer.BaseAnalyzer` subclass that can be constructed without arguments. Import calls `on_packet(pkt)` for each stored packet, `on_flow_end(flow)` per assembled flow, and `finalize()` at the end. Extensions execute in the app process. |

Storage uses filesystem protections.

### Testing

Docker builds the app internally. To run local tests, use Python 3.12 to match the Docker image, and Node.js 22 or later from the project directory.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-dev.txt
(cd backend && ../.venv/bin/python -m pytest)
npm ci --prefix frontend
npm run build --prefix frontend
(cd frontend && npx playwright install chromium && npm test -- --trace off)
```
