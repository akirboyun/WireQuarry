"""Short descriptions of what each recorded signal helps investigate and what it may affect."""

from .anomaly_catalog import CATALOG, LEGACY_KEYS
from .hostlists import DNS_RULE


def guidance(purpose_tr, impact_tr, purpose_en, impact_en):
    return {
        "purpose_tr": purpose_tr, "impact_tr": impact_tr,
        "purpose_en": purpose_en, "impact_en": impact_en,
    }


GENERAL = guidance(
    "Yakalamada incelemeye değer bir gözlemi işaretler.",
    "Etkisi, ilgili paketlerin ve ağ bağlamının incelenmesiyle anlaşılır.",
    "Flags an observation worth reviewing in the capture.",
    "The impact depends on the packets and network context.",
)

CATALOG_GUIDANCE = {
    "layer2": guidance("Yerel ağdaki cihaz kimliği ve bağlantı katmanı değişikliklerini izler.",
        "Adres çakışması veya ağ yapılandırması sorunları cihazların iletişimini aksatabilir.",
        "Tracks device identity and link-layer changes on the local network.",
        "Address conflicts or network configuration problems can disrupt device communications."),
    "reconnaissance": guidance("Hangi veya kaç sistemin yoklandığını incelemeye yardımcı olur.",
        "Ulaşılabilir cihazlar ve hizmetler ortaya çıkabilir. Yetkili envanter taramaları da bu davranışı gösterebilir.",
        "Helps identify which systems are being probed and how broadly.",
        "Reachable devices and services may be revealed. Authorized inventory scans can show the same behavior."),
    "dns": guidance("DNS çözümleme davranışındaki değişiklikleri ve olağandışı sorguları ayırır.",
        "İstemciler hedefi çözemeyebilir, yanlış adrese gidebilir veya gereksiz DNS trafiği üretebilir.",
        "Flags changes in DNS resolution and unusual queries.",
        "Clients may fail to resolve a name, reach the wrong address, or generate unnecessary DNS traffic."),
    "authentication": guidance("Oturum açma ve kimlik doğrulama trafiğini incelemeye yönlendirir.",
        "Hesap bilgileri veya erişim girişimleri ek inceleme gerektirebilir.",
        "Directs attention to sign-in and authentication traffic.",
        "Account information or access attempts may require closer review."),
    "exfiltration": guidance("Olağandışı veri aktarımını ve kullanılan kanalı bulmaya yardımcı olur.",
        "Beklenmeyen veri hareketi veya bağlantı kapasitesi kullanımı söz konusu olabilir.",
        "Helps find unusual data transfers and identify the channel used.",
        "The traffic may indicate unexpected data movement or link-capacity usage."),
    "c2": guidance("Otomatik veya tekrar eden dış iletişimi ayırmaya yardımcı olur.",
        "İletişim bir yazılımın normal kontrol trafiği veya yetkisiz bir iletişim kanalı olabilir.",
        "Helps isolate automated or recurring external communications.",
        "The pattern may reflect routine application traffic or an unauthorized communication channel."),
    "protocol_abuse": guidance("Kullanılan protokolü, portu ve hedefi incelemeye yönlendirir.",
        "Beklenmeyen bir servis yolu, ağ erişim politikalarının doğrulanmasını gerektirebilir.",
        "Directs review to the protocol, port and destination involved.",
        "An unexpected service path may warrant checking network access policy."),
    "dos": guidance("Bir hedefte yoğunlaşan veya kaynak tüketebilecek trafiği işaretler.",
        "Yoğunluk sürerse bağlantı, işlemci veya bağlantı tablosu kapasitesi tükenebilir.",
        "Flags concentrated traffic that may consume a target's resources.",
        "Sustained activity can exhaust link, CPU or connection-table capacity."),
    "lateral_movement": guidance("Yerel cihazlar arasındaki yönetim ve uzak erişim trafiğini öne çıkarır.",
        "Beklenmeyen bir oturum başka bir sisteme erişim veya yönetim yetkisi verebilir.",
        "Highlights management and remote-access traffic between local devices.",
        "An unexpected session may provide access to or control over another system."),
    "tls": guidance("TLS el sıkışması ve görülebilen sertifika bilgilerini incelemeye yardımcı olur.",
        "Güven doğrulaması, ağdaki koruma düzeyi veya bağlantının kurulması etkilenebilir.",
        "Helps review TLS handshakes and certificate information visible in the capture.",
        "Trust checks, protection in transit or the ability to establish a connection may be affected."),
    "http": guidance("Web istekleri ve yanıtları içindeki olağandışı örüntüleri işaretler.",
        "Web erişimi, sunucu performansı veya uygulama güvenliği etkilenebilir.",
        "Flags unusual patterns in web requests and responses.",
        "Web access, server performance or application security may be affected."),
    "dhcp": guidance("Cihazların ağ adresi alırken karşılaştığı davranışları inceler.",
        "Cihazlar doğru ağ ayarlarını alamayabilir veya bağlantılarını kaybedebilir.",
        "Highlights behavior during device network-address assignment.",
        "Devices may receive incorrect settings or lose network connectivity."),
    "icmp": guidance("Ağ erişilebilirliği ve hata bildirimlerindeki olağandışı ICMP trafiğini ayırır.",
        "Yönlendirme sorunları, erişim engelleri veya bağlantı yükü görülebilir.",
        "Isolates unusual ICMP traffic related to reachability checks and error reports.",
        "The traffic may indicate routing problems, blocked access or link load."),
    "iot_scada": guidance("IoT ve endüstriyel ağlarda beklenmeyen iletişimin incelenmesini sağlar.",
        "Cihaz yapılandırması, veri iletimi veya normal çalışma etkilenebilir.",
        "Highlights unexpected communications to review in IoT and industrial networks.",
        "Device configuration, telemetry or normal operation may be affected."),
    "encrypted": guidance("İçeriği görünmeyen trafiğin boyut, zamanlama ve hedef bilgilerini değerlendirir.",
        "Trafik örüntüsü değişmiş olabilir. Etkiyi değerlendirmek için uç nokta bağlamı gerekir.",
        "Reviews size, timing and destination information for encrypted traffic.",
        "The traffic pattern may have changed. Endpoint context is needed to assess the impact."),
    "volume": guidance("Olağan dışı paket hacmini veya dağılımını işaretler.",
        "Yoğunluk, bağlantı kapasitesini ve uygulamaların yanıt süresini etkileyebilir.",
        "Flags unusual packet volumes or distributions.",
        "The traffic can affect link capacity and application response times."),
}

SPECIFIC = {
    "L2-001": guidance("Tek bir IP adresi için farklı MAC adresi bildiren cihazları bulur.",
        "IP çakışması veya yanlış ARP kaydı trafiğin yanlış cihaza gitmesine ve bağlantı kesintisine yol açabilir.",
        "Identifies devices advertising different MAC addresses for the same IP.",
        "An IP conflict or incorrect ARP entry can misdirect traffic and interrupt connectivity."),
    "L2-018": guidance("Bir MAC adresinin birden çok IP adresiyle hangi paketlerde görüldüğünü gösterir.",
        "Yönlendiriciler ve sanal ağlar bu örüntüyü normalde üretebilir. Uç cihazda beklenmedikse adres atamasını inceleyin.",
        "Shows where one MAC address was observed with multiple IP addresses.",
        "Routers and virtual networks may show this normally. On an unexpected endpoint, review address assignment."),
    "RECON-001": guidance("Bir kaynaktan çok sayıda hedef veya porta giden TCP yoklamalarını ayırır.",
        "Ulaşılabilir servisler keşfedilebilir. Yetkili keşif ve güvenlik taramaları da aynı sinyali üretebilir.",
        "Highlights TCP probes from one source to many endpoints or ports.",
        "Reachable services may be discovered. Authorized discovery and assessment scans can produce the same signal."),
    "RECON-002": guidance("Az sayıda hedefe kısa sürede yoğunlaşan TCP bağlantı başlangıçlarını gösterir.",
        "Yeniden denemeler veya yoğun bağlantı girişimleri hedefin bağlantı tablosunu ve yanıt süresini etkileyebilir.",
        "Shows TCP connection attempts concentrated on a small set of destinations.",
        "Retries or a connection burst can put pressure on the destination's connection table and response times."),
    "DNS-001": guidance("Uzun ad etiketleri ve yüksek sorgu hızından DNS tünelleme belirtisi arar.",
        "DNS üzerinden ek veri taşınıyor olabilir. CDN ve telemetri sorguları da benzer davranış gösterebilir.",
        "Looks for DNS tunneling signals in long labels and high query rates.",
        "DNS may be carrying extra data. CDN and telemetry queries can show similar behavior."),
    "DNS-004": guidance("TXT türündeki DNS sorgularının olağandışı sıklığını ortaya çıkarır.",
        "TXT trafiği bir veri kanalı olarak kullanılıyor olabilir. E-posta doğrulaması ve servis keşfi de TXT üretir.",
        "Highlights unusually frequent DNS TXT queries.",
        "TXT may be used as a data channel. Email validation and service discovery also use TXT records."),
    "DOS-002": guidance("Bir hedefe yönelen yüksek UDP paket hacmini bulur.",
        "Sürekli yüksek UDP trafiği bant genişliğini tüketebilir veya normal istekleri geciktirebilir.",
        "Identifies high UDP packet volume directed at a destination.",
        "Sustained high UDP traffic can consume bandwidth or delay legitimate requests."),
    "EXF-005": guidance("ICMP paketlerindeki olağandışı veri yüklerini incelemeye çıkarır.",
        "ICMP ek veri taşımak için kullanılıyor olabilir. Ölçüm ve izleme araçları da veri yükü kullanabilir.",
        "Surfaces unusual data payloads in ICMP packets for review.",
        "ICMP may be carrying extra data. Measurement and monitoring tools can also include payloads."),
    "EXF-018": guidance("Bir kaynağın kısa sürede çok sayıda dış hedefe yayılan trafiğini gösterir.",
        "Beklenmeyen veri dağıtımı veya otomasyon görülebilir. CDN ve paralel istemci bağlantıları da benzer görünebilir.",
        "Shows traffic from one source spreading to many external destinations in a short time.",
        "The pattern can reflect unexpected data distribution or automation. CDNs and parallel client requests can look similar."),
    "HTTP-003": guidance("HTTP istemci tanımında bir tarama aracı adının görülmesini işaretler.",
        "Web uygulaması otomatik olarak yoklanıyor olabilir. İstemci tanımı aracın kimliğini doğrulamaz.",
        "Flags a scanning-tool name in the HTTP client identification.",
        "The web application may be undergoing automated probing. A client identifier cannot verify which tool was used."),
    "HTTP-009": guidance("GET sorgu dizisindeki uzun ve rastgele görünümlü değerleri ayırır.",
        "Değerler belirteç, kodlanmış veri veya izleme kimliği olabilir. İstek URL’si hassas bilgi taşıyabilir.",
        "Highlights long, random-looking values in an HTTP GET query string.",
        "Values may be tokens, encoded data or tracking identifiers. The request URL may contain sensitive information."),
    "HTTP-011": guidance("HTTP 401 ve 403 yanıtlarının yüksek oranda görüldüğü trafiği bulur.",
        "Hatalı oturum bilgileri, erişim kuralı veya tekrarlanan yetkisiz istekler erişimi aksatabilir.",
        "Identifies traffic with a high share of HTTP 401 and 403 responses.",
        "Incorrect credentials, access rules or repeated unauthorized requests can interrupt access."),
    "MISC-001": guidance("Bir yerel cihazın uygulaması sınıflandırılamayan dış port trafiğini ayırır.",
        "Özel bir uygulama, yeni bir servis veya beklenmeyen dış iletişim olabilir. Tek başına zarar göstermez.",
        "Isolates outbound traffic from a local device when the application on the destination port is unclassified.",
        "The traffic may come from a custom application, a new service or unexpected outbound communication. The signal alone does not establish harm."),
    "MITRE-001": guidance("Yerel bir hedefe tekrarlanan açık HTTP CONNECT gözlemlerini işaretler.",
        "Yetkili bir iç proxy veya trafiğin başka bir yerel cihaz üzerinden yönlendirilmesi söz konusu olabilir.",
        "Flags repeated visible HTTP CONNECT requests to a local destination.",
        "The traffic may be using an approved internal proxy or relaying through another local device."),
    "MITRE-002": guidance("Dış bir hedefe tekrarlanan açık HTTP CONNECT gözlemlerini işaretler.",
        "Dış proxy kullanımının ağ görünürlüğünü ve erişim politikasını nasıl etkilediği incelenebilir.",
        "Flags repeated visible HTTP CONNECT requests to an external destination.",
        "External proxy use may affect network visibility and how access policy is enforced."),
    DNS_RULE: guidance("Sorgulanan alan adını yerel güvenlik listeleriyle karşılaştırır.",
        "Listelenen bir hedefe erişim denenmiş olabilir. DNS sorgusu bağlantının kurulduğunu göstermez.",
        "Checks the queried domain against the local security lists.",
        "The client may have attempted to reach a listed destination. A DNS query does not establish that a connection succeeded."),
    "known_ioc": guidance("Uç noktanın yerel tehdit göstergeleriyle eşleşmesini gösterir.",
        "Bilinen riskli bir uç nokta araştırmaya değer olabilir. Listenin kaynağı ve paket kanıtı etkiyi değerlendirmeye yardımcı olur.",
        "Shows an endpoint match against local indicators of compromise.",
        "A listed endpoint may warrant investigation. List provenance and packet evidence help assess impact."),
}


def assign(keys, purpose_tr, impact_tr, purpose_en, impact_en):
    value = guidance(purpose_tr, impact_tr, purpose_en, impact_en)
    SPECIFIC.update(dict.fromkeys(keys.split(), value))


assign("AUTH-001 AUTH-002 AUTH-003 AUTH-004 AUTH-005 AUTH-006 AUTH-007",
    "Şifresiz trafikte oturum açma veya kimlik doğrulama belirtisi arar.",
    "Kimlik doğrulama verisi aynı trafiği görebilen bir kişi veya sistem tarafından okunabilir.",
    "Looks for sign-in or authentication markers in plaintext traffic.",
    "Authentication data may be readable by someone or something able to observe the same traffic.")
assign("PROTO-003 PROTO-004 PROTO-005",
    "Tanınan protokolün alışılmış portu yerine farklı bir portta kullanıldığını gösterir.",
    "Özel yapılandırma normal olabilir. Port temelli envanter veya filtreler bu servisi kaçırabilir.",
    "Shows a recognized protocol using a port other than its conventional one.",
    "Custom configurations may be legitimate. Port-based inventory or filtering may miss the service.")
assign("PROTO-006 PROTO-007 PROTO-008 PROTO-009 PROTO-010",
    "Dış IP adresine dosya aktarımı veya uzak erişimle ilişkilendirilen bir porta giden trafiği gösterir.",
    "Servis etkinse dış uçla dosya veya oturum paylaşılabilir. Port eşleşmesi başarılı bir oturum kanıtı değildir.",
    "Flags traffic to an external IP on a port associated with file transfer or remote access.",
    "If the service is active, files or an interactive session may be exposed to an external peer. A port match does not establish that a session succeeded.")
assign("PROTO-011 PROTO-012 PROTO-013 PROTO-014 PROTO-015 PROTO-016 PROTO-017",
    "Dış IP adresine veri tabanı, veri deposu veya dizin hizmetiyle ilişkilendirilen bir porta giden trafiği gösterir.",
    "Servis etkinse dış uçla veri veya dizin sorguları yapılabilir. Kimlik doğrulama ve sorgu sonucu ayrıca incelenir.",
    "Flags traffic to an external IP on a port associated with database, data-store or directory services.",
    "If the service is active, an external peer may exchange data or directory queries. Authentication and query results require separate evidence.")
assign("L2-004 L2-016 L2-017",
    "MAC adresinin üretici veya yerel atama işaretlerini incelemeye yardımcı olur.",
    "Cihaz kimliği ve envanter eşleştirmesi zorlaşabilir. Sanallaştırma ve gizlilik özellikleri bu adresleri yaygın olarak kullanır.",
    "Helps review vendor-prefix and local-assignment information for a MAC address.",
    "Device identification and inventory matching may be harder. Virtualization and privacy features commonly use these addresses.")
assign("DNS-013 IOC-001 IOC-002 IOC-003 IOC-004",
    "Kaydedilmiş bir tehdit göstergesi eşleşmesine dikkat çeker.",
    "Etkisini değerlendirmek için eşleşen hedef, listenin kaynağı ve yakalamada gerçekleşen işlem incelenir.",
    "Highlights a recorded match against a threat indicator.",
    "Assessing impact requires the matched destination, list provenance and the action shown in the capture.")

LEGACY = {legacy: key for key, legacy in LEGACY_KEYS.items()}

# Replace jargon-heavy captions with what the implemented detector actually observes.
SHORT_SUMMARIES = {
    "MISC-001": ("Yerel bir cihaz, uygulaması sınıflandırılamayan dış bir yüksek porta trafik gönderdi.",
                 "A local device sent traffic to a high external port with no identified application protocol."),
    "AUTH-001": ("Şifresiz HTTP, FTP veya Telnet trafiğinde kimlik doğrulama belirtisi görüldü.",
                 "An authentication marker was observed in plaintext HTTP, FTP or Telnet traffic."),
    "HTTP-003": ("HTTP User-Agent alanında bilinen bir tarama aracının adı görüldü.",
                 "The HTTP User-Agent contained the name of a known scanning tool."),
    "HTTP-009": ("HTTP GET sorgu dizisinde uzun ve rastgele görünümlü veri görüldü.",
                 "Long, random-looking data was observed in the HTTP GET query string."),
    "HTTP-011": ("Bir kaynaktan gelen HTTP yanıtlarının önemli bir bölümü 401 veya 403 kodu taşıyordu.",
                 "A high share of HTTP responses from one source had status 401 or 403."),
}

RULE_DESCRIPTIONS = {
    "EXF-005": (
        "Kural, ICMP paketlerinin veri yükünde tünelleme belirtisi olabilecek olağandışı örüntüleri işaretler.",
        "This rule flags unusual patterns in ICMP payloads that may indicate tunneling.",
    ),
}


def for_rule(key):
    return SPECIFIC.get(key) or CATALOG_GUIDANCE.get(CATALOG.get(key, {}).get("category"), GENERAL)


CATEGORY_SOLUTIONS = {
    "layer2": ("IP ve MAC eşleşmelerini cihaz envanteriyle karşılaştırın. Onaysız bir adres çakışması varsa kaynak bağlantıyı ayırın ve doğru adres atamasını doğrulayın.",
               "Compare IP and MAC mappings with the device inventory. For an unauthorized conflict, isolate the source connection and verify the correct address assignment."),
    "reconnaissance": ("Kaynağı, yoklanan hedefleri ve zaman aralığını yetkili tarama kayıtlarıyla karşılaştırın. Onaysız trafiği kaynakta sınırlandırın.",
                       "Compare the source, targets and time window with authorized scan records. Restrict unauthorized traffic at the source."),
    "dns": ("Sorgu adını, yanıtı ve çözümleyiciyi inceleyin. İstemcinin onaylı DNS sunucularını kullandığını doğrulayın.",
            "Review the query name, response and resolver. Verify that the client uses approved DNS resolvers."),
    "authentication": ("Oturum açan kaynağı ve hizmeti doğrulayın. Şifresiz aktarımı kaldırın. Maruziyet doğrulanırsa ilgili kimlik bilgilerini yenileyin.",
                       "Verify the sign-in source and service. Remove plaintext transmission and rotate affected credentials if exposure is confirmed."),
    "exfiltration": ("Aktarımın hedefini, hacmini ve iş gerekçesini doğrulayın. Yetkisiz aktarım doğrulanırsa ilgili çıkış yolunu durdurun.",
                     "Verify the transfer destination, volume and business purpose. Stop the relevant egress path if an unauthorized transfer is confirmed."),
    "c2": ("Tekrarlanan hedefi zaman çizelgesi ve cihazın beklenen hizmetleriyle karşılaştırın. Onaysız iletişim kanalı doğrulanırsa hedefi ve ilgili cihazı sınırlandırın.",
           "Compare the recurring destination with the timeline and the device's expected services. Restrict the destination and affected device if an unauthorized channel is confirmed."),
    "protocol_abuse": ("Hedef port ve hizmetin ağ politikasına uygunluğunu doğrulayın. Gereksiz dış erişimi güvenlik duvarıyla kısıtlayın.",
                        "Verify that the destination port and service are allowed by policy. Restrict unnecessary external access at the firewall."),
    "dos": ("Trafiğin hedefte yarattığı yükü ölçün. Anormal yoğunluk doğrulanırsa hedefi korumak için hız sınırlaması veya yukarı akış filtrelemesi uygulayın.",
            "Measure the load on the destination. If the surge is confirmed, protect the target with rate limiting or upstream filtering."),
    "lateral_movement": ("Kaynak hesabı ve hedef cihazı yetkili yönetim kayıtlarıyla karşılaştırın. Onaysız oturumları sonlandırın ve yönetim erişimini sınırlandırın.",
                         "Compare the source account and destination with approved administration records. End unauthorized sessions and restrict management access."),
    "tls": ("El sıkışmasını, TLS sürümünü ve görülen sertifikayı hizmetin beklenen yapılandırmasıyla karşılaştırın. Doğrulanan sertifika veya yapılandırma hatasını düzeltin.",
            "Compare the handshake, TLS version and visible certificate with the expected service configuration. Correct confirmed certificate or configuration errors."),
    "http": ("İlgili isteği, yanıt kodunu ve sunucu kaydını birlikte inceleyin. Doğrulanan uygulama veya erişim kuralı sorununu düzeltin.",
             "Review the request, response status and server log together. Correct confirmed application or access-policy issues."),
    "dhcp": ("İstemci MAC adreslerini, DHCP sunucusunu ve kiralama kayıtlarını karşılaştırın. Onaysız sunucuları ayırın ve adres havuzunu doğrulayın.",
             "Compare client MAC addresses, DHCP servers and lease records. Isolate unauthorized servers and verify the address pool."),
    "icmp": ("ICMP türünü, veri yükünü ve kaynağı beklenen izleme trafiğiyle karşılaştırın. Doğrulanan kötüye kullanımı uygun ağ noktasında kısıtlayın.",
             "Compare the ICMP type, payload and source with expected monitoring traffic. Restrict confirmed abuse at the appropriate network boundary."),
    "iot_scada": ("Trafiği cihaz envanteri ve beklenen kontrol işlemleriyle karşılaştırın. Gerekli olmayan erişimi cihazın işleyişini koruyarak ayırın.",
                  "Compare traffic with device inventory and expected control operations. Isolate unnecessary access while preserving device operation."),
    "encrypted": ("Hedefi ve zamanlamayı cihazın beklenen uygulamalarıyla karşılaştırın. Belirsiz kalırsa uç nokta ve bağlantı kayıtlarını inceleyin.",
                  "Compare the destination and timing with expected device applications. If unclear, inspect endpoint and connection logs."),
    "volume": ("Paket hacmini önceki ölçümlerle karşılaştırın ve artışa en çok katkı yapan akışları inceleyin. Doğrulanan kapasite sorununda trafik yükünü azaltın.",
               "Compare packet volume with baseline measurements and inspect the largest contributing flows. Reduce traffic load if a capacity issue is confirmed."),
    "misc": ("Hedef IP ve portu kaynak cihazın uygulama kayıtlarıyla doğrulayın. İş gereği olmayan dış bağlantıyı kaynakta sınırlandırın.",
             "Verify the destination IP and port against the source device's application logs. Restrict external connections without a business purpose."),
}

SPECIFIC_SOLUTIONS = {
    "EXF-005": ("Kaynak cihazı, ICMP paket yükünü ve tekrar sıklığını onaylı izleme trafiğiyle karşılaştırın. Yetkisiz veri aktarımı doğrulanırsa ilgili kaynağın dış ICMP trafiğini kısıtlayın.",
                 "Compare the source device, ICMP payload and frequency with approved monitoring traffic. Restrict outbound ICMP from the source if unauthorized transfer is confirmed."),
    "L2-001": ("Eşleşen IP için ARP ve DHCP kayıtlarını karşılaştırın. Onaysız MAC adresini ağda bulun ve doğru adres atamasını geri yükleyin.",
                "Compare ARP and DHCP records for the IP. Locate the unauthorized MAC address, if any, and restore the correct address assignment."),
    "DNS-001": ("Sorgu adlarını, hedef çözümleyiciyi ve kaynak cihazı normal DNS trafiğiyle karşılaştırın. Tünelleme doğrulanırsa ilgili alan adını kısıtlayın ve kaynağı inceleyin.",
                 "Compare queried names, the resolver and the source device with baseline DNS traffic. If tunneling is confirmed, restrict the domain and inspect the source."),
    "HTTP-011": ("Hata veren URL, kaynak ve zaman aralığını erişim günlükleriyle karşılaştırın. Doğrulanan parola veya izin sorununu giderin.",
                   "Compare the affected URL, source and time window with access logs. Correct the confirmed credential or authorization problem."),
    DNS_RULE: ("Alan adını, güvenlik listesi kaynağını ve sonraki bağlantıları inceleyin. Risk doğrulanırsa alan adını engelleyin ve ilgili cihazı gözden geçirin.",
               "Review the domain, the security-list source and subsequent connections. If risk is confirmed, block the domain and examine the device involved."),
    "MITRE-001": ("HTTP proxy hedefini onaylı ağ yapılandırmasıyla karşılaştırın. Beklenmeyen iç proxy erişimini sınırlandırın.",
                  "Compare the HTTP proxy destination with approved network configuration. Restrict unexpected access to an internal proxy."),
    "MITRE-002": ("Dış HTTP proxy hedefini izin verilen çıkış politikasıyla doğrulayın. Onaysız hedefe CONNECT erişimini sınırlandırın.",
                  "Verify the external HTTP proxy destination against approved egress policy. Restrict CONNECT access to unauthorized destinations."),
}


def solution_for(key):
    if key in SPECIFIC_SOLUTIONS:
        return SPECIFIC_SOLUTIONS[key]
    if key in {"known_ioc", "DNS-013", "IOC-001", "IOC-002", "IOC-003", "IOC-004"}:
        return SPECIFIC_SOLUTIONS[DNS_RULE]
    if key == "L2-004":
        return CATEGORY_SOLUTIONS["layer2"]
    return CATEGORY_SOLUTIONS.get(CATALOG.get(key, {}).get("category"), ("", ""))
