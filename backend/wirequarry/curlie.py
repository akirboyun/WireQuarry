"""Offline, homepage-only classification from Curlie directory exports."""
import gzip
import tarfile
from tempfile import TemporaryFile
from urllib.request import HTTPRedirectHandler, build_opener
from urllib.parse import urlsplit

from . import domain_categories as dc, hostlists

CACHE_NAME = "curlie-categories.json.gz"
URL = "https://share.innkube.fim.uni-passau.de/curlie-rdf/curlie-rdf-all.tar.gz"
SOURCE = "https://curlie.org/"
# Prefer specific directory branches. Avoid inferring a topic from a company news page.
BRANCHES = {
    "World/Türkçe/Basın_ve_Yayın/Gazeteler": "news",
    "World/Türkçe/Basın_ve_Yayın/Haberler": "news",
    "World/Türkçe/Alışveriş": "shopping",
    "World/Türkçe/Bilgisayar/İnternet/Web/Web_Portalleri": "portal",
    "World/Türkçe/Bilgisayar/İnternet/Arama": "search",
    "World/Türkçe/Bilim/Yer_Bilimleri/Meteoroloji": "weather",
    "World/Türkçe/Eğlence_ve_Yaşam/Tatil_ve_Yolculuk/Seyahat_Hazırlıkları/Döviz_Kurları": "finance",
    "World/Türkçe/Ekonomi_ve_İş_Dünyası/Tüketici_Ürün_ve_Hizmetleri/Kuyumcular": "jewelry",
    "World/Türkçe/Toplum/Devlet/Bakanlıklar/Milli_Eğitim_Bakanlığı": "education",
    "World/Türkçe/Kaynaklar/Sözlükler": "reference",
    "World/Türkçe/Sağlık": "health",
    "World/Türkçe/Spor": "sports",
    "World/Türkçe/Eğitim": "education",
    "News/Newspapers": "news",
    "Computers/Internet/Searching/Search_Engines": "search",
    "Reference/Encyclopedias": "reference",
    "Arts/Movies": "media",
    "Shopping": "shopping",
}


def records(archive, ending):
    archive.seek(0)
    with gzip.GzipFile(fileobj=archive) as stream, tarfile.open(fileobj=stream, mode="r|") as tar:
        for index, member in enumerate(tar):
            if index > 500 or member.offset_data + member.size > 1536 * 1024**2:
                raise ValueError("Oversized Curlie directory")
            if not member.isfile() or not member.name.endswith(ending):
                continue
            with tar.extractfile(member) as file:
                while line := file.readline(65537):
                    if len(line) > 65536:
                        raise ValueError("Oversized Curlie record")
                    yield line.rstrip(b"\r\n").split(b"\t")


def parse(archive):
    categories = {}
    for row in records(archive, "-s.tsv"):
        if len(row) < 2:
            continue
        path = row[1].decode("utf8", "replace")
        while path:
            if path in BRANCHES:
                categories[row[0]] = BRANCHES[path]
                break
            path = path.rpartition("/")[0]
    topics = {}
    for row in records(archive, "-c.tsv"):
        category = categories.get(row[-1])
        if not category:
            continue
        try:
            url = urlsplit(row[0].decode())
        except ValueError:
            continue
        if (url.scheme not in ("http", "https") or url.path not in ("", "/")
                or url.query or url.fragment or url.username is not None):
            continue
        host = hostlists.domain_name((url.hostname or "").removeprefix("www."))
        if host:
            topics.setdefault(host, set()).add(category)
    return [(host, False, next(iter(tags)), "Curlie", SOURCE)
            for host, tags in sorted(topics.items()) if len(tags) == 1]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected Curlie redirect")


def refresh(directory):
    with TemporaryFile() as archive:
        with build_opener(NoRedirect()).open(URL, timeout=60) as response:
            while chunk := response.read(1024**2):
                if archive.tell() + len(chunk) > 256 * 1024**2:
                    raise ValueError("Oversized Curlie download")
                archive.write(chunk)
        entries = parse(archive)
    if len(entries) < 1000:
        raise ValueError("Incomplete Curlie data")
    return dc.save(directory, CACHE_NAME, entries)


def read_cache(directory):
    return dc.read_cache(directory, CACHE_NAME)
