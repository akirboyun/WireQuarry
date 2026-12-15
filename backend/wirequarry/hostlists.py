import gzip
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import HTTPRedirectHandler, Request, build_opener

BASE_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/"
CATALOG_URL = BASE_URL + "filters.json"
DNS_RULE = "dns_hostlist_match"
CACHE_NAME = "hostlists.json.gz"
CACHE_VERSION = 1

# Threat indicators from the registry’s Security group and the regional
# CERT Polska and Ukrainian Security sources. These keys exclude policy lists.
SECURITY_FEEDS = frozenset({
    "scam_blocklist_by_durablenapkin", "urlhaus_filter_online", "dandelion_sprouts_anti_malware_list",
    "phishing_army", "curben_phishing_filter", "staklerware_indicators_list", "shadowwhisperers_malware_list",
    "hagezi_threat_intelligence_feeds", "ublock_badware_risks", "POL_cert_polska_list_of_malicious_domains",
    "ukrainian_security_filter",
})
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download_bytes(url, limit):
    request = Request(url, headers={"User-Agent": "WireQuarry/1.0", "Accept-Encoding": "identity",
                                    "Cache-Control": "no-cache"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Hostlist download exceeds size limit")
    return data


def download(url, limit):
    return download_bytes(url, limit).decode("utf-8-sig")


def domain_name(value):
    domain = value.strip().rstrip(".").lower()
    if not domain.isascii():
        try:
            domain = domain.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    labels = domain.split(".")
    if len(domain) <= 253 and len(labels) > 1 and not labels[-1].isdigit() and all(LABEL.fullmatch(s) for s in labels):
        return domain
    return None


def domain_rule(pattern):
    if pattern.startswith("||") and pattern.endswith("^"):
        return "suffix", domain_name(pattern[2:-1])
    if pattern.startswith("|") and pattern.endswith("|"):
        return "exact", domain_name(pattern[1:-1])
    return "exact", domain_name(pattern)


@dataclass
class Feed:
    key: str
    name: str
    version: str
    url: str
    exact: set[str]
    suffix: set[str]
    allow_exact: set[str]
    allow_suffix: set[str]
    unsupported: int

    def public(self):
        return dict(key=self.key, name=self.name, version=self.version, url=self.url,
                    rules=len(self.exact) + len(self.suffix), unsupported=self.unsupported)

    def match(self, domain, parents):
        if domain in self.allow_exact or any(parent in self.allow_suffix for parent in parents):
            return None
        if domain in self.exact:
            return domain
        return next((parent for parent in parents if parent in self.suffix), None)


def compile_feed(source, text):
    positive = {"exact": set(), "suffix": set()}
    exceptions = {"exact": set(), "suffix": set()}
    unsupported = 0
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not line or line.startswith(("!", "[")):
            continue
        is_exception = line.startswith("@@")
        pattern, separator, modifiers = line.removeprefix("@@").partition("$")
        kind, domain = domain_rule(pattern)
        if is_exception or modifiers == "badfilter":
            if not domain:
                raise ValueError(f"Unsupported exception in {source['key']}")
            exceptions[kind].add(domain)
        elif domain and not separator:
            positive[kind].add(domain)
        else:
            parts = line.split()
            if len(parts) > 1 and not separator:
                try:
                    address = ip_address(parts[0])
                except ValueError:
                    address = None
                if address and (address.is_unspecified or address.is_loopback):
                    positive["exact"].update(name for value in parts[1:] if (name := domain_name(value)))
                    continue
            unsupported += 1
    if not any(positive.values()):
        raise ValueError(f"No supported block rules in {source['key']}")
    return Feed(**source, **positive, allow_exact=exceptions["exact"], allow_suffix=exceptions["suffix"], unsupported=unsupported)


@dataclass
class Snapshot:
    checked_at: str
    generation: str
    feeds: list[Feed]

    def match(self, domain):
        labels = domain.split(".")
        parents = [".".join(labels[index:]) for index in range(len(labels) - 1)]
        return [{"name": feed.name, "version": feed.version, "url": feed.url, "matched_domain": matched}
                for feed in self.feeds if (matched := feed.match(domain, parents))]


def read_cache(directory):
    try:
        with gzip.open(Path(directory) / CACHE_NAME, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return None
    if data["schema"] != CACHE_VERSION:
        return None
    feeds = [Feed(**{key: set(value) if isinstance(value, list) else value for key, value in item.items()})
             for item in data["feeds"]]
    return Snapshot(data["checked_at"], data["generation"], feeds)


def write_cache(path, data):
    with NamedTemporaryFile(dir=path.parent, prefix="hostlists-", suffix=".tmp", delete=False) as file:
        temporary = Path(file.name)
    try:
        with gzip.open(temporary, "wt", encoding="utf-8", compresslevel=3) as handle:
            json.dump(data, handle, ensure_ascii=False, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def save_cache(directory, snapshot):
    feeds = [{key: sorted(value) if isinstance(value, set) else value for key, value in vars(feed).items()}
             for feed in snapshot.feeds]
    write_cache(Path(directory) / CACHE_NAME, dict(schema=CACHE_VERSION, checked_at=snapshot.checked_at,
                                                  generation=snapshot.generation, feeds=feeds))


def refresh(directory, cached):
    catalog = json.loads(download(CATALOG_URL, 2 * 1024**2))
    existing = {feed.key: feed for feed in cached.feeds} if cached else {}
    feeds = []
    for entry in catalog["filters"]:
        key = entry["filterKey"]
        if key not in SECURITY_FEEDS or entry.get("deprecated"):
            continue
        source = dict(key=key, name=entry["name"], version=entry["version"], url=entry["downloadUrl"])
        filter_id = entry["filterId"]
        if type(filter_id) is not int or filter_id < 1 or source["url"] != f"{BASE_URL}filter_{filter_id}.txt":
            raise ValueError("Unexpected hostlist URL in the catalog")
        prior = existing.get(key)
        if prior and all(getattr(prior, field) == value for field, value in source.items()):
            feeds.append(prior)
        else:
            feeds.append(compile_feed(source, download(source["url"], 32 * 1024**2)))
    if not feeds:
        raise ValueError("The catalog contains no supported security feeds")
    feeds.sort(key=lambda item: item.key)
    identity = json.dumps([CACHE_VERSION, [feed.public() for feed in feeds]], sort_keys=True).encode()
    snapshot = Snapshot(datetime.now(timezone.utc).isoformat(), sha256(identity).hexdigest(), feeds)
    save_cache(directory, snapshot)
    return snapshot
