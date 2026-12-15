import gzip
import io
import json
import tarfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from . import hostlists

CACHE_NAME = "domain-categories.json.gz"
ADGUARD = hostlists.BASE_URL + "services.json"
UT1 = "https://dsi.ut-capitole.fr/blacklists/download/"
UT1_GROUPS = {"shopping": "shopping", "press": "news", "audio-video": "streaming", "social_networks": "social_network"}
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


def read_cache(directory):
    try:
        with gzip.open(Path(directory) / CACHE_NAME, "rt", encoding="utf-8") as handle:
            cached = json.load(handle)
    except FileNotFoundError:
        return None
    return Snapshot(cached["checked_at"], cached["entries"])


def refresh(directory):
    with ThreadPoolExecutor() as pool:
        service_catalog = pool.submit(hostlists.download, ADGUARD, 2 * 1024**2)
        archives = {key: pool.submit(hostlists.download_bytes, UT1 + f"{key}.tar.gz", 2 * 1024**2)
                    for key in UT1_GROUPS}
    entries = list(adguard_entries(service_catalog.result()))
    if not entries:
        raise ValueError("AdGuard catalog contains no categorized domains")
    for key, group in UT1_GROUPS.items():
        domains = list(ut1_entries(key, group, archives[key].result()))
        if not domains:
            raise ValueError(f"UT1 {key} has no domains")
        entries.extend(domains)
    snapshot = Snapshot(datetime.now(timezone.utc).isoformat(), entries)
    hostlists.write_cache(Path(directory) / CACHE_NAME, {"checked_at": snapshot.checked_at, "entries": entries})
    return snapshot
