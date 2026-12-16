"""Read the checksummed, expanded V2Fly release. Only literal host rules are eligible."""
import re
from hashlib import sha256
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import domain_categories as dc, hostlists

CACHE_NAME = "v2fly-categories.json.gz"
URL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat_plain.yml"
CHECKSUM = URL + ".sha256sum"
GROUPS = {
    "porn":"adult",
    "ads-all":"ads", "telemetry":"tracking", "ai-!cn":"ai", "ai-cn":"ai", "ai-chat-!cn":"ai",
    "cdn-!cn":"cdn", "cdn-cn":"cdn", "communication":"messenger", "container":"software",
    "dev":"software", "ecommerce":"shopping", "finance":"finance", "games":"gaming",
    "social-media-!cn":"social_network", "social-media-cn":"social_network", "vpnservices":"vpn",
    "scholar-!cn":"education", "netdisk-!cn":"storage", "cryptocurrency":"crypto",
    "antivirus":"security", "password-management":"security", "tech-media":"news",
    "forums":"forums", "voip":"voip", "speedtest":"network", "doh":"dns",
    "remote-control":"remote_access", "media":"media", "entertainment":"entertainment",
}
# A named service is more specific than the company that owns it.
SERVICES = {
    "apple":("Apple","technology"), "microsoft":("Microsoft","technology"),
    "google":("Google","technology"), "yandex":("Yandex","technology"),
    "wikimedia":("Wikimedia","reference"),
    "youtube":("YouTube","streaming"), "netflix":("Netflix","streaming"), "spotify":("Spotify","streaming"),
    "github":("GitHub","software"), "gitlab":("GitLab","software"), "openai":("OpenAI","ai"),
    "amazon":("Amazon","shopping"), "whatsapp":("WhatsApp","messenger"), "telegram":("Telegram","messenger"),
    "instagram":("Instagram","social_network"), "twitter":("X","social_network"),
    "tiktok":("TikTok","social_network"), "linkedin":("LinkedIn","social_network"),
    "steam":("Steam","gaming"), "wikipedia":("Wikipedia","education"),
}


SPECIALTIES = {
    ("google", "recaptcha.net"): ("reCAPTCHA", "security"),
    ("google", "www.recaptcha.net"): ("reCAPTCHA", "security"),
    ("microsoft", "office.com"): ("Microsoft 365", "productivity"),
    ("microsoft", "microsoftonline.com"): ("Microsoft", "identity"),
    ("wikimedia", "wikipedia.org"): ("Wikipedia", "reference"),
}


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if (target.scheme != "https" or target.netloc not in ("github.com","release-assets.githubusercontent.com",
                "objects.githubusercontent.com") or
                (target.netloc=="github.com" and not target.path.startswith("/v2fly/domain-list-community/releases/"))):
            raise ValueError("Unexpected V2Fly release host")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def download(url, limit):
    with build_opener(ReleaseRedirect()).open(Request(url,headers={"User-Agent":"WireQuarry/1.0"}),timeout=35) as r:
        data = r.read(limit+1)
    if len(data)>limit:
        raise ValueError("V2Fly release exceeds size limit")
    return data


def parse(data, checksum):
    if not checksum.split() or sha256(data).hexdigest().encode()!=checksum.split()[0]:
        raise ValueError("V2Fly checksum mismatch")
    # Parse the publisher's flat, quoted line format without executing regex or YAML tags.
    group = ""
    entries = set()
    for line in data.decode("utf-8-sig").splitlines():
        if line.startswith("  - name: "):
            group = line[10:].strip('"')
            continue
        if not line.startswith('      - "'):
            continue
        match = re.fullmatch(r'      - "(domain|full):([^:@"]+)(?::([^"]+))?"',line)
        if not match:
            continue
        kind, name, attrs = match.groups()
        tags = set((attrs or "").split(","))
        labels = set()
        if group.startswith("category-") and (cat:=GROUPS.get(group[9:])):
            labels.add((cat,"V2Fly · "+group[9:]))
        if group in SERVICES and not tags.intersection({"@ads","@telemetry"}):
            service, category = SPECIALTIES.get((group, name), SERVICES[group])
            labels.add((category,"V2Fly · "+service))
        for attr, cat in (("@ads","ads"),("@telemetry","tracking")):
            if attr in tags:
                labels.add((cat,"V2Fly · "+cat))
        if labels and (domain:=hostlists.domain_name(name)):
            for category, source in labels:
                entries.add((domain,kind=="domain",category,source,URL))
    if not entries:
        raise ValueError("No usable V2Fly rules")
    return sorted(entries)


def refresh(directory):
    entries=parse(download(URL,32*1024**2),download(CHECKSUM,512))
    if len(entries)<1000:
        raise ValueError("Incomplete V2Fly release")
    return dc.save(directory,CACHE_NAME,entries)


def read_cache(directory):
    return dc.read_cache(directory,CACHE_NAME)
