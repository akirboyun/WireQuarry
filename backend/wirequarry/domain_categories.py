import gzip
import io
import json
import tarfile
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from . import hostlists

LEGACY_NAME = "domain-categories.json.gz"
CACHE_NAME = "adguard-categories.json.gz"
ADGUARD = hostlists.BASE_URL + "services.json"
UT1 = "https://dsi.ut-capitole.fr/blacklists/download/"
UT1_GROUPS = {"shopping": "shopping", "press": "news", "audio-video": "streaming", "social_networks": "social_network",
              "bank":"banking", "games":"gaming", "chat":"chat", "webmail":"webmail",
              "vpn":"vpn", "educational_games":"educational_games"}
MAX_UT1_ARCHIVE = 32 * 1024**2


def adguard_entries(text):
    data = json.loads(text)
    groups = {group["id"] for group in data["groups"]}
    for service in data["blocked_services"]:
        if service["group"] not in groups:
            continue
        for rule in service["rules"]:
            kind, domain = hostlists.domain_rule(rule)
            if domain:
                yield [domain, kind == "suffix", service["group"], service["name"], ADGUARD]


def ut1_entries(key, group, archive):
    with gzip.GzipFile(fileobj=io.BytesIO(archive)) as source:
        expanded = source.read(MAX_UT1_ARCHIVE + 1)
    if len(expanded) > MAX_UT1_ARCHIVE:
        raise ValueError("UT1 category archive exceeds its expanded size limit")
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as handle:
        item = handle.getmember(f"{key}/domains")
        if not item.isfile() or item.size > 4 * 1024**2:
            raise ValueError("Invalid UT1 category file")
        with handle.extractfile(item) as file:
            for line in file.read().decode("utf-8-sig").splitlines():
                if domain := hostlists.domain_name(line):
                    yield [domain, True, group, "UT1 – Université Toulouse Capitole", UT1 + f"{key}.tar.gz"]


class Snapshot:
    def __init__(self, checked_at, entries):
        self.checked_at = checked_at
        self.entries = entries
        self.generation = sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()
        self.exact = defaultdict(list)
        self.suffix = defaultdict(list)
        for domain, suffix, category, name, url in entries:
            index = self.suffix if suffix else self.exact
            index[domain].append(dict(category=category, name=name, url=url, domain=domain))
        self.match = lru_cache(maxsize=8192)(self.lookup)

    def lookup(self, domain):
        if not domain:
            return []
        labels = domain.split(".")
        matches = list(self.exact.get(domain, ()))
        for i in range(len(labels) - 1):
            matches.extend(self.suffix.get(".".join(labels[i:]), ()))
        # Keep the most specific observation from each catalog and category.
        unique = {}
        for entry in matches:
            key = entry["category"], entry["url"]
            unique.setdefault(key, entry)
        return list(unique.values())

    def public(self):
        return sorted({entry[4] for entry in self.entries})


def legacy(directory, ut1):
    old = read_cache(directory, LEGACY_NAME)
    if old:
        rows = [r for r in old.entries if r[4].startswith(UT1)==ut1]
        if rows:
            return Snapshot(old.checked_at, rows)


def read_cache(directory, name=CACHE_NAME):
    try:
        with gzip.open(Path(directory) / name, "rt", encoding="utf-8") as handle:
            cached = json.load(handle)
    except FileNotFoundError:
        return legacy(directory,False) if name==CACHE_NAME else None
    return Snapshot(cached["checked_at"], cached["entries"])


def save(directory, name, entries):
    snapshot = Snapshot(datetime.now(timezone.utc).isoformat(), entries)
    hostlists.write_cache(Path(directory) / name, {"checked_at": snapshot.checked_at, "entries": entries})
    return snapshot


def refresh(directory):
    entries = list(adguard_entries(hostlists.download(ADGUARD,2*1024**2)))
    if not entries:
        raise ValueError("Empty AdGuard Services catalog")
    return save(directory,CACHE_NAME,entries)


class Combined:
    def __init__(self,*catalogs):
        self.catalogs=[c for c in catalogs if c]
        self.generation=sha256(":".join(c.generation for c in self.catalogs).encode()).hexdigest()

    def match(self,domain):
        return [entry for catalog in self.catalogs for entry in catalog.match(domain)]


class PublicInstitutions:
    """TRABİS allocation policy, not a list of individual websites."""
    generation = "trabis-gov-tr-1"
    url = "https://www.trabis.gov.tr/content/gerekliBelgeler"

    def public(self):
        return [self.url]

    def match(self, domain):
        if domain and domain.endswith(".gov.tr") and hostlists.domain_name(domain):
            return [dict(domain="gov.tr", category="government", name="TRABİS", url=self.url)]
        return []


TRABIS = PublicInstitutions()


def reviewed(directory):
    """Optional installation-specific, exact-host evidence. Never send traffic to a lookup API."""
    path = Path(directory) / "reviewed-domains.json"
    try:
        from urllib.parse import urlsplit
        if not path.exists():
            return None
        with path.open("rb") as f:
            rows = json.loads(f.read(1024 * 1024))
        entries = []
        for host, category, source, url in rows:
            if (not all(isinstance(v, str) for v in (host, category, source, url))
                    or hostlists.domain_name(host) != host or not category.isidentifier()
                    or not source or not url.startswith("https://") or not urlsplit(url).hostname):
                raise ValueError("Invalid domain evidence")
            entries.append([host, False, category, source, url])
        return Snapshot(None, entries)
    except (ValueError, TypeError, OSError):
        import logging
        logging.getLogger(__name__).warning("Invalid reviewed-domains.json")
        return None
